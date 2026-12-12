// Copyright (c) 2011-2014 The Bitcoin developers
// Copyright (c) 2025 The GeoCoin developers
// Distributed under the MIT software license

#include "geocoinapplication.h"
#include "geocoincore.h"
#include "geocoingui.h"
#include "clientmodel.h"
#include "walletmodel.h"
#include "transactiontablemodel.h"
#include "networkstyle.h"
#include "intro.h"
#include "guiutil.h"

#include "geocoin/wallet/wallet.hpp"
#include "geocoin/consensus/consensus.hpp"
#include "geocoin/core/transaction.hpp"
#include "geocoin/state/state.hpp"
#include "geocoin/types.hpp"

#include <QDebug>
#include <QDialog>
#include <QMessageBox>
#ifdef GEOCOIN_NATIVE_MACOS
#include "GeoCoinNativeFrontend.h"
#endif
#include <QSettings>
#include <QDir>
#include <QLocale>
#include <QMetaObject>
#include <QThread>
#include <QTimer>
#include <QSplashScreen>
#include <QPixmap>
#include <QFile>
#include <QFileInfo>
#include <QTextStream>
#include <QDateTime>
#include <QElapsedTimer>
#include <QProcessEnvironment>
#include <algorithm>
#include <utility>
#include <vector>

static void writeSmokeTrace(const QString& message)
{
    if (!qEnvironmentVariableIsSet("GEOCOIN_QT_SMOKE_TRACE")) {
        return;
    }

    QFile traceFile(QDir::temp().filePath(QStringLiteral("geocoin-core-smoke.log")));
    if (!traceFile.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text)) {
        return;
    }

    QTextStream out(&traceFile);
    out << QDateTime::currentDateTimeUtc().toString(Qt::ISODate)
        << " pid=" << QCoreApplication::applicationPid()
        << " " << message << '\n';
}

namespace {
bool parseHashHex(const QString& hex, geocoin::Hash256& out)
{
    const QString clean = hex.trimmed();
    if (clean.size() != 64) {
        return false;
    }
    for (int i = 0; i < 32; ++i) {
        bool ok = false;
        const auto value = clean.mid(i * 2, 2).toUInt(&ok, 16);
        if (!ok) {
            return false;
        }
        out[static_cast<size_t>(i)] = static_cast<geocoin::byte>(value);
    }
    return true;
}

int envInt(const char* name, int fallback, int minimum, int maximum)
{
    bool ok = false;
    const int value = QProcessEnvironment::systemEnvironment()
        .value(QString::fromLatin1(name))
        .toInt(&ok);
    if (!ok) {
        return fallback;
    }
    return std::max(minimum, std::min(maximum, value));
}

void writeGuiE2eTrace(const QString& dataDirectory, const QString& message)
{
    QStringList tracePaths;
    if (!dataDirectory.isEmpty()) {
        tracePaths << QDir(dataDirectory).filePath(QStringLiteral("geocoin-core-e2e.log"));
    }
    tracePaths << QDir::temp().filePath(QStringLiteral("geocoin-core-e2e.log"));

    for (const QString& path : tracePaths) {
        QFile traceFile(path);
        if (!traceFile.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text)) {
            continue;
        }

        QTextStream out(&traceFile);
        out << QDateTime::currentDateTimeUtc().toString(Qt::ISODate)
            << " pid=" << QCoreApplication::applicationPid()
            << " " << message << '\n';
    }
}
}


GeoCoinApplication::GeoCoinApplication(int &argc, char **argv)
    : QApplication(argc, argv)
    , coreThread(nullptr)
    , executor(nullptr)
    , clientModel(nullptr)
    , walletModel(nullptr)
    , window(nullptr)
    , pollTimer(nullptr)
    , miningSha256Backend(QStringLiteral("auto"))
    , noAutoConnect(false)
    , returnValue(0)
    , shutdownRequested(false)
    , smokeTestMode_(false)
    , guiE2eTestMode_(false)
{
    setQuitOnLastWindowClosed(false);

    GUIUtil::applyApplicationTheme(this, GUIUtil::currentTheme());
}

GeoCoinApplication::~GeoCoinApplication()
{
    // QApplication is still alive here. A failed stop keeps its owners alive
    // and its retry UI usable; destruction cannot safely impose a deadline.
    drainShutdown();
    GUIUtil::cleanseQString(startupWalletPassword_);
}

int GeoCoinApplication::exec()
{
    const int result = QApplication::exec();
    if (result != 0) returnValue = result;
    drainShutdown();
    return result;
}

void GeoCoinApplication::drainShutdown()
{
    if (shutdownComplete_) return;
    requestShutdown();
    // QApplication::exec resets Qt's quit state after an external exit().
    // Do not destroy the core merely because an outer event loop was exited.
    while (!shutdownComplete_) QApplication::exec();
}

bool GeoCoinApplication::requestMiningStopAsync()
{
    auto mining = nodeComponents_.services.mining;
    if (!mining) {
        return false;
    }
    const bool started = miningStopAction_.start([mining = std::move(mining)]() {
        mining->stop_mining();
    });
    return started || miningStopAction_.isRunning();
}

bool GeoCoinApplication::reapMiningStopIfFinished()
{
    return miningStopAction_.reapIfFinished();
}


void GeoCoinApplication::stopCoreThread() noexcept
{
    if (!coreThread) {
        return;
    }

    emit stopThread();
    if (!coreThread->wait(10000)) {
        coreThread->quit();
        coreThread->wait();
    }
}

void GeoCoinApplication::setDataDirectory(const QString &dataDir)
{
    dataDirectory = dataDir;
}

void GeoCoinApplication::addNode(const QString &node)
{
    addNodes.append(node);
}

void GeoCoinApplication::addConnectPeer(const QString &node)
{
    connectPeers.append(node);
}

void GeoCoinApplication::setNoAutoConnect(bool value)
{
    noAutoConnect = value;
}

void GeoCoinApplication::setMiningSha256Backend(const QString& backend)
{
    miningSha256Backend = backend;
}

void GeoCoinApplication::setStartupWalletPassword(QString password)
{
    GUIUtil::cleanseQString(startupWalletPassword_);
    startupWalletPassword_ = std::move(password);
}

static QLocale localeFromCode(const QString& code) {
    if (code == "ru") {
        return QLocale(QLocale::Russian);
    }
    return QLocale(QLocale::English);
}

bool GeoCoinApplication::setLanguage(const QString &languageCode)
{
#ifdef GEOCOIN_NATIVE_MACOS
    // Accept plain codes ("ru") and locale specs ("ru_RU.UTF-8"); GEOCOIN_LANG
    // is the environment fallback when QSettings 'ui/language' is unset.
    QString code = languageCode.trimmed().toLower();
    if (code.isEmpty()) {
        code = QString::fromLocal8Bit(qgetenv("GEOCOIN_LANG")).trimmed().toLower();
    }
    code = code.split('_').value(0).split('.').value(0);
#else
    const QString code = languageCode.trimmed().toLower();
#endif
    if (code == currentLanguage_) {
        return true;
    }

    if (!currentLanguage_.isEmpty()) {
        removeTranslator(&appTranslator_);
    }

    currentLanguage_.clear();

    if (code == "en" || code.isEmpty()) {
        QLocale::setDefault(localeFromCode("en"));
        currentLanguage_ = "en";

        const QString fileName = QStringLiteral("geocoin_en.qm");
        bool loaded = appTranslator_.load(QStringLiteral(":/translations/%1").arg(fileName));
        if (!loaded) {
            const QString appDir = QCoreApplication::applicationDirPath();
            loaded = appTranslator_.load(QDir(appDir).filePath(QStringLiteral("translations/%1").arg(fileName)));
        }
        if (loaded) {
            installTranslator(&appTranslator_);
        }
        return true;
    }

    const QString fileName = QStringLiteral("geocoin_%1.qm").arg(code);

    bool loaded = appTranslator_.load(QStringLiteral(":/translations/%1").arg(fileName));
    if (!loaded) {
        const QString appDir = QCoreApplication::applicationDirPath();
        const QString fsPath = QDir(appDir).filePath(QStringLiteral("translations/%1").arg(fileName));
        loaded = appTranslator_.load(fsPath);
    }

    if (loaded) {
        installTranslator(&appTranslator_);
        QLocale::setDefault(localeFromCode(code));
        currentLanguage_ = code;
        return true;
    }

    QLocale::setDefault(localeFromCode("en"));
    currentLanguage_ = "en";
    return false;
}

void GeoCoinApplication::applyLanguageFromSettings()
{
    QSettings settings;
#ifdef GEOCOIN_NATIVE_MACOS
    const QString code = settings.value(QStringLiteral("ui/language")).toString();
#else
    const QString code = settings.value(QStringLiteral("ui/language"), QStringLiteral("en")).toString();
#endif
    setLanguage(code);
}

void GeoCoinApplication::createWindow(const NetworkStyle *networkStyle)
{
    window = new GeoCoinGUI(networkStyle);
    window->setDataDirectory(dataDirectory);

    // Create poll timer in main thread (before initialization)
    pollTimer = new QTimer(this);
    pollTimer->setInterval(100);
    pollTimer->setTimerType(Qt::CoarseTimer);

    // Показываем окно сразу: пользователь видит инициализацию в реальном времени.
#ifdef GEOCOIN_NATIVE_MACOS
    if (platformName() == QStringLiteral("cocoa")) {
        nativeFrontend = std::make_unique<GeoCoinNativeFrontend>(*this, *window, dataDirectory, network_);
        return;
    }
#endif
    window->show();
}

void GeoCoinApplication::createSplashScreen(const NetworkStyle *networkStyle)
{
    // Без splash-экрана: прогресс синхронизации показываем в статус-баре главного окна.
}

void GeoCoinApplication::startThread()
{
    if (coreThread)
        return;

    coreThread = new QThread(this);
    executor = new GeoCoinCore();
    executor->setDataDirectory(dataDirectory);
    executor->setAddNodes(addNodes);
    executor->setConnectPeers(connectPeers);
    executor->setNoAutoConnect(noAutoConnect);
    executor->setMiningSha256Backend(miningSha256Backend.isEmpty() ? QStringLiteral("auto") : miningSha256Backend);
    executor->setRuntimeOptions(network_, p2pPort_, activationManifestPath_);
    if (!property("geocoinTestDataDirectory").toString().isEmpty() && network_ == QStringLiteral("degree-load"))
        executor->setProperty("geocoinTestStopFailures", property("geocoinTestCoreStopFailures"));
    executor->moveToThread(coreThread);

    // Communication to and from thread
    connect(executor, SIGNAL(initializeResult(bool, const QString&)),
            this, SLOT(initializeResult(bool, const QString&)));
    connect(executor, SIGNAL(shutdownResult()),
            this, SLOT(shutdownResult()));
    connect(executor, &GeoCoinCore::shutdownFailed, this, &GeoCoinApplication::shutdownFailed);
    connect(executor, SIGNAL(runawayException(const QString&)),
            this, SLOT(handleRunawayException(const QString&)));
    connect(this, SIGNAL(requestedInitialize()),
            executor, SLOT(initialize()));
    connect(this, SIGNAL(requestedShutdown()),
            executor, SLOT(shutdown()));

    // Make sure executor object is deleted in its own thread
    connect(coreThread, &QThread::finished, executor, &QObject::deleteLater);
    connect(this, SIGNAL(stopThread()), coreThread, SLOT(quit()));

    coreThread->start();
}

void GeoCoinApplication::requestInitialize()
{
    if (shutdownRequested || coreThread) return;
    startThread();
    emit requestedInitialize();
}

void GeoCoinApplication::requestGuiSmokeTest()
{
    smokeTestMode_ = true;
    writeSmokeTrace(QStringLiteral("requestGuiSmokeTest scheduled"));
    QTimer::singleShot(0, this, &GeoCoinApplication::runGuiSmokeTest);
}

void GeoCoinApplication::requestGuiE2eTest()
{
    guiE2eTestMode_ = true;
    QTimer::singleShot(0, this, &GeoCoinApplication::runGuiE2eTest);
}

void GeoCoinApplication::requestShutdown()
{
    if (shutdownRequested) return;
    shutdownRequested = true;
    GUIUtil::cleanseQString(startupWalletPassword_);
    ++statusGeneration_;
    for (auto* timer : findChildren<QTimer*>(QString(), Qt::FindDirectChildrenOnly)) {
        timer->stop();
        timer->disconnect();
    }
    if (window) window->beginShutdown();
#ifdef GEOCOIN_NATIVE_MACOS
    if (nativeFrontend) nativeFrontend->beginShutdown();
#endif
    if (walletModel) walletModel->beginQuiesce();

    shutdownPollTimer_ = new QTimer(this);
    shutdownPollTimer_->setInterval(25);
    connect(shutdownPollTimer_, &QTimer::timeout, this, [this]() {
        if (coreShutdownQueued_) return;
        if (window && !window->minersStopped()) return;
        if (!shutdownMiningStarted_) {
            shutdownMiningStarted_ = true;
            requestMiningStopAsync();
        }
        if (!reapMiningStopIfFinished()) return;
        if (!statusPollAction_.reapIfFinished()) return;
        if (walletModel && !walletModel->isQuiesced()) {
            if (walletModel->walletOperationCode() == QStringLiteral("wallet_sync_stop_failed")) {
                shutdownPollTimer_->stop();
                shutdownFailed(walletModel->walletOperationError());
            }
            return;
        }
        if (QApplication::activeModalWidget() != nullptr) {
            for (QWidget* widget : QApplication::topLevelWidgets()) {
                if (auto* dialog = qobject_cast<QDialog*>(widget); dialog && dialog->isModal()) {
                    dialog->reject();
                }
            }
            return;
        }
        if (miningStopAction_.failed()) {
            qCritical() << "CPU stop action failed [cpu_stop_failed]; retaining the node for authoritative core shutdown";
        }
        coreShutdownQueued_ = true;
        shutdownPollTimer_->stop();
        // Pages, timer closures and models can all own node/DB services.
        // Destroy them before the core, and join the core before returning main.
#ifdef GEOCOIN_NATIVE_MACOS
        nativeFrontend.reset();
#endif
        delete window;
        window = nullptr;
        delete walletModel;
        walletModel = nullptr;
        delete clientModel;
        clientModel = nullptr;
        nodeComponents_ = {};
        if (executor) emit requestedShutdown();
        else shutdownResult();
    });
    shutdownPollTimer_->start();
}

void GeoCoinApplication::runGuiSmokeTest()
{
    if (shutdownRequested) return;
    writeSmokeTrace(QStringLiteral("runGuiSmokeTest entered"));
    QString error;
#ifdef GEOCOIN_NATIVE_MACOS
    writeSmokeTrace(QStringLiteral("runGuiSmokeTest branch=%1")
                        .arg(property("geocoinUiLayoutTest").toBool() ? "layout" : "smoke"));
#endif
    if (!window) {
        returnValue = 1;
        qCritical() << "GeoCoin GUI smoke test failed: main window was not created";
        writeSmokeTrace(QStringLiteral("runGuiSmokeTest failed: no window"));
    }
#ifdef GEOCOIN_NATIVE_MACOS
    else if (nativeFrontend) {
        returnValue = nativeFrontend->runSmokeChecks(property("geocoinUiLayoutTest").toBool(), &error) ? 0 : 1;
        if (returnValue) qCritical() << "GeoCoin AppKit GUI smoke test failed:" << error;
        else qInfo() << "GeoCoin AppKit GUI smoke test passed";
    }
#endif
    else if (!(property("geocoinUiLayoutTest").toBool()
                     ? window->runLayoutChecks(&error)
                     : window->runSmokeChecks(&error))) {
        returnValue = 1;
        qCritical() << "GeoCoin GUI smoke test failed:" << error;
        writeSmokeTrace(QStringLiteral("runGuiSmokeTest failed: %1").arg(error));
    } else {
        returnValue = 0;
        qInfo() << "GeoCoin GUI smoke test passed";
        writeSmokeTrace(QStringLiteral("runGuiSmokeTest passed"));
    }

    if (window) {
        window->hide();
    }
    writeSmokeTrace(QStringLiteral("runGuiSmokeTest exiting"));
    exit(returnValue);
}

void GeoCoinApplication::runGuiE2eTest()
{
    if (shutdownRequested) return;
    struct E2eState {
        enum Phase {
            WaitPeers,
            WaitInitialSync,
            StartMiningMaturity,
            WaitMaturityBlocks,
            StopMiningAfterMaturity,
            WaitBalance,
            SendTransaction,
            WaitSyncBeforeConfirmation,
            StartMiningConfirmation,
            WaitConfirmationBlock,
            StopMiningAfterConfirmation,
            WaitPropagation,
            VerifyTransaction,
            Done
        };

        Phase phase = WaitPeers;
        QElapsedTimer elapsed;
        qint64 lastTickMs = 0;
        qint64 lastReportMs = 0;
        qint64 syncStartMs = 0;
        qint64 propagationStartMs = 0;
        geocoin::Height startHeight = 0;
        geocoin::Height txHeight = 0;
        geocoin::Height confirmedTxHeight = 0;
        QString txid;
        bool miningStarted = false;
        bool stopRequested = false;
    };

    const auto nodeInfo = nodeComponents_.services.info;
    const auto miningControl = nodeComponents_.services.mining;
    const auto chainState = nodeComponents_.chain_state;
    if (!window || !clientModel || !walletModel || !nodeInfo ||
        !miningControl || !chainState) {
        qCritical() << "GeoCoin GUI e2e failed: GUI/core/wallet was not initialized";
        returnValue = 1;
        requestShutdown();
        return;
    }

    auto state = std::make_shared<E2eState>();
    state->elapsed.start();
    state->lastTickMs = 0;
    state->startHeight = clientModel->getCachedStatus().current_height;

    const int peerTimeoutSec = envInt("GEOCOIN_QT_E2E_PEER_TIMEOUT_SEC", 180, 15, 1800);
    const int syncTimeoutSec = envInt("GEOCOIN_QT_E2E_SYNC_TIMEOUT_SEC", 600, 30, 3600);
    const int totalTimeoutSec = envInt("GEOCOIN_QT_E2E_TIMEOUT_SEC", 1800, 60, 7200);
    const int watchdogSec = envInt("GEOCOIN_QT_E2E_WATCHDOG_SEC", 30, 10, 300);
    const int extraBlocksAfterTx = envInt("GEOCOIN_QT_E2E_EXTRA_BLOCKS_AFTER_TX", 1, 0, 10);
    const int propagationWaitSec = envInt("GEOCOIN_QT_E2E_PROPAGATION_SEC", 45, 0, 600);
    const int desiredPeers = std::max(1, std::min(2, addNodes.size()));
    const int threadCap = GUIUtil::availableCpuThreads();
    const int miningThreads = envInt(
        "GEOCOIN_QT_E2E_THREADS",
        threadCap,
        1,
        threadCap
    );

    writeGuiE2eTrace(dataDirectory, QStringLiteral("start height=%1 desired_peers=%2 peer_timeout_sec=%3 sync_timeout_sec=%4 total_timeout_sec=%5 watchdog_sec=%6 mining_threads=%7 extra_blocks_after_tx=%8 propagation_wait_sec=%9 addnodes=%10")
        .arg(state->startHeight)
        .arg(desiredPeers)
        .arg(peerTimeoutSec)
        .arg(syncTimeoutSec)
        .arg(totalTimeoutSec)
        .arg(watchdogSec)
        .arg(miningThreads)
        .arg(extraBlocksAfterTx)
        .arg(propagationWaitSec)
        .arg(addNodes.join(QStringLiteral(","))));

    QObject::connect(walletModel, &WalletModel::transactionCreated, this, [state](const QString& txid) {
        state->txid = txid;
    }, Qt::UniqueConnection);

    auto timer = new QTimer(this);
    timer->setInterval(1000);
    timer->setTimerType(Qt::PreciseTimer);

    QObject::connect(timer, &QTimer::timeout, this, [this, timer, state, nodeInfo, miningControl, chainState, desiredPeers, miningThreads, peerTimeoutSec, syncTimeoutSec, totalTimeoutSec, watchdogSec, extraBlocksAfterTx, propagationWaitSec]() {
        if (shutdownRequested) return;
        const qint64 nowMs = state->elapsed.elapsed();
        if (state->lastTickMs > 0 && nowMs - state->lastTickMs > static_cast<qint64>(watchdogSec) * 1000) {
            qCritical() << "GeoCoin GUI e2e failed: event loop watchdog detected UI stall";
            writeGuiE2eTrace(dataDirectory, QStringLiteral("FAIL event loop stall delta_ms=%1").arg(nowMs - state->lastTickMs));
            returnValue = 1;
            timer->stop();
            timer->deleteLater();
            requestShutdown();
            return;
        } else if (state->lastTickMs > 0 && nowMs - state->lastTickMs > 10000) {
            writeGuiE2eTrace(dataDirectory, QStringLiteral("WARN event loop delay delta_ms=%1").arg(nowMs - state->lastTickMs));
        }
        state->lastTickMs = nowMs;

        const auto status = clientModel->getCachedStatus();
        if (nowMs > static_cast<qint64>(totalTimeoutSec) * 1000) {
            qCritical() << "GeoCoin GUI e2e failed: timeout";
            writeGuiE2eTrace(dataDirectory, QStringLiteral("FAIL timeout phase=%1 height=%2 peers=%3 mining=%4 txid=%5")
                .arg(static_cast<int>(state->phase))
                .arg(status.current_height)
                .arg(static_cast<qulonglong>(status.authenticated_peers))
                .arg(status.mining ? 1 : 0)
                .arg(state->txid));
            if (miningControl->is_mining()) {
                (void)requestMiningStopAsync();
            }
            returnValue = 1;
            timer->stop();
            timer->deleteLater();
            requestShutdown();
            return;
        }

        clientModel->updateNumBlocks(status.current_height);
        clientModel->updateNumConnections(static_cast<int>(status.authenticated_peers));
        clientModel->updateMining(status.mining, static_cast<int>(status.mining_threads), status.hashrate, status.mined_blocks_accepted);
        walletModel->pollBalanceChanged();

        if (state->lastReportMs == 0 || nowMs - state->lastReportMs >= 5000) {
            state->lastReportMs = nowMs;
            writeGuiE2eTrace(dataDirectory, QStringLiteral("tick phase=%1 height=%2 target=%3 best_peer=%4 initial_sync_complete=%5 peers=%6 mining=%7 hashrate=%8 balance=%9 txid=%10")
                .arg(static_cast<int>(state->phase))
                .arg(status.current_height)
                .arg(status.target_height)
                .arg(status.best_peer_height)
                .arg(status.initial_sync_complete ? 1 : 0)
                .arg(static_cast<qulonglong>(status.authenticated_peers))
                .arg(status.mining ? 1 : 0)
                .arg(static_cast<double>(status.hashrate))
                .arg(walletModel->getBalance())
                .arg(state->txid));
        }

        switch (state->phase) {
        case E2eState::WaitPeers:
            if (status.authenticated_peers >= static_cast<size_t>(desiredPeers)) {
                qInfo() << "GeoCoin GUI e2e: peers connected" << status.authenticated_peers;
                writeGuiE2eTrace(dataDirectory, QStringLiteral("peers connected count=%1")
                    .arg(static_cast<qulonglong>(status.authenticated_peers)));
                state->syncStartMs = nowMs;
                state->phase = E2eState::WaitInitialSync;
            } else if (nowMs > static_cast<qint64>(peerTimeoutSec) * 1000) {
                qCritical() << "GeoCoin GUI e2e failed: only" << status.authenticated_peers
                            << "authenticated peers, expected" << desiredPeers;
                writeGuiE2eTrace(dataDirectory, QStringLiteral("FAIL peers count=%1 expected=%2")
                    .arg(static_cast<qulonglong>(status.authenticated_peers))
                    .arg(desiredPeers));
                returnValue = 1;
                timer->stop();
                timer->deleteLater();
                requestShutdown();
            }
            break;

        case E2eState::WaitInitialSync:
            if (status.initial_sync_complete) {
                state->startHeight = status.current_height;
                qInfo() << "GeoCoin GUI e2e: initial sync complete at height" << status.current_height
                        << "best peer height" << status.best_peer_height;
                writeGuiE2eTrace(dataDirectory, QStringLiteral("initial sync complete height=%1 target=%2 best_peer=%3")
                    .arg(status.current_height)
                    .arg(status.target_height)
                    .arg(status.best_peer_height));
                state->phase = E2eState::StartMiningMaturity;
            } else if (state->syncStartMs > 0 &&
                       nowMs - state->syncStartMs > static_cast<qint64>(syncTimeoutSec) * 1000) {
                qCritical() << "GeoCoin GUI e2e failed: initial sync timeout";
                writeGuiE2eTrace(dataDirectory, QStringLiteral("FAIL initial sync timeout height=%1 target=%2 best_peer=%3 syncing=%4 reason=%5")
                    .arg(status.current_height)
                    .arg(status.target_height)
                    .arg(status.best_peer_height)
                    .arg(status.syncing ? 1 : 0)
                    .arg(QString::fromStdString(status.mining_block_reason)));
                returnValue = 1;
                timer->stop();
                timer->deleteLater();
                requestShutdown();
            }
            break;

        case E2eState::StartMiningMaturity: {
            const QString miningAddress = walletModel->getAddress();
            if (miningAddress.isEmpty()) {
                qCritical() << "GeoCoin GUI e2e failed: wallet address is empty";
                writeGuiE2eTrace(dataDirectory, QStringLiteral("FAIL wallet address is empty"));
                returnValue = 1;
                timer->stop();
                timer->deleteLater();
                requestShutdown();
                break;
            }
            const geocoin::Address address(miningAddress.toStdString());
            if (!miningControl->start_mining(static_cast<size_t>(miningThreads), address)) {
                if (clientModel->getCachedStatus().mining_blocked_by_sync) {
                    const auto blockedStatus = clientModel->getCachedStatus();
                    writeGuiE2eTrace(dataDirectory, QStringLiteral("mining deferred until sync height=%1 best_peer=%2 reason=%3")
                        .arg(blockedStatus.current_height)
                        .arg(blockedStatus.best_peer_height)
                        .arg(QString::fromStdString(blockedStatus.mining_block_reason)));
                    state->syncStartMs = nowMs;
                    state->phase = E2eState::WaitInitialSync;
                    break;
                }
                qCritical() << "GeoCoin GUI e2e failed: GUI/node mining did not start";
                writeGuiE2eTrace(dataDirectory, QStringLiteral("FAIL mining did not start"));
                returnValue = 1;
                timer->stop();
                timer->deleteLater();
                requestShutdown();
                break;
            }
            qInfo() << "GeoCoin GUI e2e: mining started, threads" << miningThreads
                    << "start_height" << state->startHeight;
            writeGuiE2eTrace(dataDirectory, QStringLiteral("mining started address=%1 threads=%2 start_height=%3")
                .arg(miningAddress)
                .arg(miningThreads)
                .arg(state->startHeight));
            state->phase = E2eState::WaitMaturityBlocks;
            break;
        }

        case E2eState::WaitMaturityBlocks:
            if (status.current_height >= state->startHeight + geocoin::consensus::params::COINBASE_MATURITY + 1) {
                state->phase = E2eState::StopMiningAfterMaturity;
                state->stopRequested = false;
            }
            break;

        case E2eState::StopMiningAfterMaturity:
            if (!state->stopRequested) {
                state->stopRequested = requestMiningStopAsync();
            } else if (reapMiningStopIfFinished() && !miningControl->is_mining()) {
                walletModel->updateBalance();
                qInfo() << "GeoCoin GUI e2e: maturity mining stopped at height" << status.current_height
                        << "balance" << walletModel->getBalance();
                writeGuiE2eTrace(dataDirectory, QStringLiteral("maturity mining stopped height=%1 balance=%2")
                    .arg(status.current_height)
                    .arg(walletModel->getBalance()));
                state->phase = E2eState::WaitBalance;
            }
            break;

        case E2eState::WaitBalance: {
            walletModel->updateBalance();
            const qint64 relayFee = walletModel->estimateFee(static_cast<qint64>(geocoin::COIN));
            if (walletModel->getBalance() > relayFee + static_cast<qint64>(geocoin::COIN)) {
                state->phase = E2eState::SendTransaction;
            }
            break;
        }

        case E2eState::SendTransaction: {
            const QString toAddress = walletModel->getAddress();
            state->txid.clear();
            const auto result = walletModel->sendCoins(
                toAddress,
                static_cast<qint64>(geocoin::COIN),
                walletModel->estimateFee(static_cast<qint64>(geocoin::COIN)),
                QString()
            );
            if (result != WalletModel::OK || state->txid.isEmpty()) {
                qCritical() << "GeoCoin GUI e2e failed: WalletModel sendCoins failed, code" << result;
                writeGuiE2eTrace(dataDirectory, QStringLiteral("FAIL sendCoins code=%1 txid=%2")
                    .arg(static_cast<int>(result))
                    .arg(state->txid));
                returnValue = 1;
                timer->stop();
                timer->deleteLater();
                requestShutdown();
                break;
            }
            state->txHeight = status.current_height;
            qInfo() << "GeoCoin GUI e2e: transaction submitted" << state->txid;
            writeGuiE2eTrace(dataDirectory, QStringLiteral("transaction submitted txid=%1 height=%2")
                .arg(state->txid)
                .arg(state->txHeight));
            state->phase = E2eState::StartMiningConfirmation;
            break;
        }

        case E2eState::WaitSyncBeforeConfirmation:
            if (status.initial_sync_complete) {
                writeGuiE2eTrace(dataDirectory, QStringLiteral("sync before confirmation complete height=%1 best_peer=%2")
                    .arg(status.current_height)
                    .arg(status.best_peer_height));
                state->phase = E2eState::StartMiningConfirmation;
            } else if (state->syncStartMs > 0 &&
                       nowMs - state->syncStartMs > static_cast<qint64>(syncTimeoutSec) * 1000) {
                qCritical() << "GeoCoin GUI e2e failed: confirmation sync timeout";
                writeGuiE2eTrace(dataDirectory, QStringLiteral("FAIL confirmation sync timeout height=%1 target=%2 best_peer=%3 syncing=%4")
                    .arg(status.current_height)
                    .arg(status.target_height)
                    .arg(status.best_peer_height)
                    .arg(status.syncing ? 1 : 0));
                returnValue = 1;
                timer->stop();
                timer->deleteLater();
                requestShutdown();
            }
            break;

        case E2eState::StartMiningConfirmation: {
            const geocoin::Address address(walletModel->getAddress().toStdString());
            if (!miningControl->start_mining(static_cast<size_t>(miningThreads), address)) {
                if (clientModel->getCachedStatus().mining_blocked_by_sync) {
                    const auto blockedStatus = clientModel->getCachedStatus();
                    writeGuiE2eTrace(dataDirectory, QStringLiteral("confirmation mining deferred until sync height=%1 best_peer=%2 reason=%3")
                        .arg(blockedStatus.current_height)
                        .arg(blockedStatus.best_peer_height)
                        .arg(QString::fromStdString(blockedStatus.mining_block_reason)));
                    state->syncStartMs = nowMs;
                    state->phase = E2eState::WaitSyncBeforeConfirmation;
                    break;
                }
                qCritical() << "GeoCoin GUI e2e failed: confirmation mining did not start";
                writeGuiE2eTrace(dataDirectory, QStringLiteral("FAIL confirmation mining did not start"));
                returnValue = 1;
                timer->stop();
                timer->deleteLater();
                requestShutdown();
                break;
            }
            state->phase = E2eState::WaitConfirmationBlock;
            break;
        }

        case E2eState::WaitConfirmationBlock:
            if (!state->txid.isEmpty()) {
                geocoin::Hash256 txHash{};
                if (parseHashHex(state->txid, txHash) && chainState->get_transaction(txHash)) {
                    if (state->confirmedTxHeight == 0) {
                        state->confirmedTxHeight = status.current_height;
                        writeGuiE2eTrace(dataDirectory, QStringLiteral("transaction confirmed txid=%1 height=%2")
                            .arg(state->txid)
                            .arg(status.current_height));
                    }
                    const geocoin::Height targetHeight =
                        state->confirmedTxHeight + static_cast<geocoin::Height>(extraBlocksAfterTx);
                    if (status.current_height >= targetHeight) {
                        state->phase = E2eState::StopMiningAfterConfirmation;
                        state->stopRequested = false;
                        break;
                    }
                    if (state->lastReportMs == nowMs) {
                        writeGuiE2eTrace(dataDirectory, QStringLiteral("mining extra propagation block current_height=%1 target_height=%2")
                            .arg(status.current_height)
                            .arg(targetHeight));
                    }
                }
            }
            if (status.current_height >= state->txHeight + 1 && state->lastReportMs == nowMs) {
                writeGuiE2eTrace(dataDirectory, QStringLiteral("waiting for own tx confirmation txid=%1 height=%2")
                    .arg(state->txid)
                    .arg(status.current_height));
            }
            if (status.current_height >= state->txHeight + 12 + static_cast<geocoin::Height>(extraBlocksAfterTx)) {
                qCritical() << "GeoCoin GUI e2e failed: own transaction was not confirmed" << state->txid;
                writeGuiE2eTrace(dataDirectory, QStringLiteral("FAIL own tx not confirmed txid=%1 height=%2 tx_height=%3")
                    .arg(state->txid)
                    .arg(status.current_height)
                    .arg(state->txHeight));
                returnValue = 1;
                state->phase = E2eState::StopMiningAfterConfirmation;
                state->stopRequested = false;
            }
            break;

        case E2eState::StopMiningAfterConfirmation:
            if (!state->stopRequested) {
                state->stopRequested = requestMiningStopAsync();
            } else if (reapMiningStopIfFinished() && !miningControl->is_mining()) {
                state->propagationStartMs = nowMs;
                writeGuiE2eTrace(dataDirectory, QStringLiteral("confirmation mining stopped height=%1 propagation_wait_sec=%2")
                    .arg(status.current_height)
                    .arg(propagationWaitSec));
                state->phase = E2eState::WaitPropagation;
            }
            break;

        case E2eState::WaitPropagation:
            if (state->propagationStartMs <= 0 ||
                nowMs - state->propagationStartMs >= static_cast<qint64>(propagationWaitSec) * 1000) {
                state->phase = E2eState::VerifyTransaction;
            }
            break;

        case E2eState::VerifyTransaction: {
            geocoin::Hash256 hash{};
            geocoin::core::Transaction tx;
            const auto confirmedTx = (parseHashHex(state->txid, hash) && chainState)
                ? chainState->get_transaction(hash)
                : nullptr;
            if (!confirmedTx) {
                qCritical() << "GeoCoin GUI e2e failed: confirmed tx not found" << state->txid;
                writeGuiE2eTrace(dataDirectory, QStringLiteral("FAIL confirmed tx not found txid=%1").arg(state->txid));
                returnValue = 1;
            } else {
                qInfo() << "GeoCoin GUI e2e passed:"
                        << "height" << status.current_height
                        << "peers" << status.authenticated_peers
                        << "txid" << state->txid;
                writeGuiE2eTrace(dataDirectory, QStringLiteral("PASS height=%1 peers=%2 txid=%3")
                    .arg(status.current_height)
                    .arg(static_cast<qulonglong>(status.authenticated_peers))
                    .arg(state->txid));
                returnValue = 0;
            }
            state->phase = E2eState::Done;
            timer->stop();
            timer->deleteLater();
            requestShutdown();
            break;
        }

        case E2eState::Done:
            break;
        }
    });

    timer->start();
}

void GeoCoinApplication::initializeResult(bool success, const QString &error)
{
    bool passwordScheduledForOpen = false;
    struct StartupPasswordGuard {
        QString& password;
        const bool& keep;
        ~StartupPasswordGuard() {
            if (!keep) {
                GUIUtil::cleanseQString(password);
            }
        }
    } startupPasswordGuard{startupWalletPassword_, passwordScheduledForOpen};

    if (shutdownRequested) return;
    // Set exit result
    returnValue = success ? 0 : 1;

    if (success) {
        // Receive one coherent owning runtime bundle. The concrete Node stays
        // inside GeoCoinCore and never leaks into ordinary GUI code.
        auto components = executor->getNodeComponents();
        auto wallet = std::make_shared<geocoin::wallet::Wallet>();
        if (!components.complete()) {
            qCritical() << "GeoCoin initialization returned incomplete runtime components";
            returnValue = 1;
            requestShutdown();
            return;
        }
        nodeComponents_ = components;

        // Создаем модели в главном (GUI) потоке.
        clientModel = new ClientModel(this);
        clientModel->setNodeComponents(components);

        walletModel = new WalletModel(this);
        const QString walletDataDir = executor->getNodeDataDirectory();
        walletModel->setDataDirectory(walletDataDir);
        if (!walletModel->setRuntimeContext(wallet, components)) {
            qCritical() << "GeoCoin initialization could not bind the GUI runtime context";
            returnValue = 1;
            requestShutdown();
            return;
        }

        // Production first-run wallet creation is explicit and password-gated.
        // The isolated GUI E2E harness creates a temporary unencrypted wallet so
        // its existing non-interactive transaction scenario remains usable.
        if (guiE2eTestMode_ && !walletModel->isWalletLoaded() &&
            !walletModel->createWallet(QDir(dataDirectory).filePath(QStringLiteral("e2e.wallet")), QString())) {
            qCritical() << "GeoCoin GUI e2e failed: could not create temporary wallet";
            returnValue = 1;
            requestShutdown();
            return;
        }


        // Set models in window (window is already visible)
        window->setClientModel(clientModel);
        window->setWalletModel(walletModel);
#ifdef GEOCOIN_NATIVE_MACOS
        if (nativeFrontend) nativeFrontend->setModels(clientModel, walletModel);
        else
#endif
        connect(clientModel, &ClientModel::message, window, [this](const QString& title, const QString& text, unsigned int) {
            if (shutdownRequested || !window) return;
            auto* message = new QMessageBox(QMessageBox::Warning, title, text, QMessageBox::Ok, window);
            message->setTextFormat(Qt::PlainText);
            message->setWindowModality(Qt::NonModal);
            message->setAttribute(Qt::WA_DeleteOnClose);
            message->show();
        });
        QString initialPath = WalletModel::initialWalletPath(walletDataDir, startupWalletPath_);
        if (initialPath.isEmpty() && startupWalletPath_.isEmpty()) {
            const QString networkDefault = QDir(walletDataDir).filePath(QStringLiteral("wallet.dat"));
            const QString legacyDefault = QDir(dataDirectory).filePath(QStringLiteral("wallet.dat"));
            if (QFileInfo::exists(networkDefault)) initialPath = networkDefault;
            else if (QFileInfo::exists(legacyDefault)) initialPath = legacyDefault;
        }
        if (!guiE2eTestMode_ && !initialPath.isEmpty()) {
            passwordScheduledForOpen = true;
            QTimer::singleShot(0, this, [this, initialPath]() {
                QString password = std::move(startupWalletPassword_);
                GUIUtil::ScopedQStringCleanser passwordCleanser(password);
                GUIUtil::cleanseQString(startupWalletPassword_);
                if (shutdownRequested || !window) return;
                window->openWalletPath(initialPath, password);
            });
        }

        connect(pollTimer, &QTimer::timeout, this, &GeoCoinApplication::pollNodeStatus);
        pollTimer->start();
        pollNodeStatus();

        if (guiE2eTestMode_) {
            QTimer::singleShot(0, this, &GeoCoinApplication::requestGuiE2eTest);
        }

    } else {
        // Initialization failed
        if (smokeTestMode_) {
            qCritical() << "GeoCoin initialization failed during smoke mode:" << error;
        } else {
            QMessageBox::critical(nullptr, tr("GeoCoin"),
                tr("Initialization failed: %1").arg(error));
        }
        requestShutdown();
    }
}

void GeoCoinApplication::shutdownResult()
{
    if (!shutdownRequested || shutdownComplete_) return;
    stopCoreThread();
    executor = nullptr;
    shutdownComplete_ = true;
    emit shutdownCompleted();
    QApplication::exit(0);
}

void GeoCoinApplication::pollNodeStatus()
{
    if (shutdownRequested || !clientModel || !walletModel || !window ||
        !statusPollAction_.reapIfFinished()) return;
    if (statusPending_) {
        statusPending_ = false;
        if (!statusPollAction_.failed() && statusSnapshotGeneration_ == statusGeneration_) {
            const auto& status = *statusSnapshot_;
            statusFailureReported_ = false;
            clientModel->updateStatus(status);
            walletModel->pollBalanceChanged();
#ifdef GEOCOIN_NATIVE_MACOS
            auto reportProgress = [this](double progress, int current, int target) {
                if (nativeFrontend) {
                    nativeFrontend->setSyncProgress(progress, current, target);
                    return;
                }
                window->setSyncProgress(progress, current, target);
            };
            if (status.syncing && status.target_height > 0) {
                reportProgress(static_cast<double>(status.current_height) / status.target_height,
                               status.current_height, status.target_height);
            } else {
                int current = 0;
                int target = 0;
                if (walletModel->getRescanProgress(current, target)) {
                    reportProgress(target > 0 ? static_cast<double>(current) / target : 0.0, current, target);
                } else {
                    reportProgress(1.0, status.current_height, status.current_height);
                }
            }
#else
            if (status.syncing && status.target_height > 0) {
                window->setSyncProgress(static_cast<double>(status.current_height) / status.target_height,
                    status.current_height, status.target_height);
            } else {
                int current = 0;
                int target = 0;
                if (walletModel->getRescanProgress(current, target)) {
                    window->setSyncProgress(target > 0 ? static_cast<double>(current) / target : 0.0, current, target);
                } else {
                    window->setSyncProgress(1.0, status.current_height, status.current_height);
                }
            }
#endif
        } else if (statusPollAction_.failed() && !statusFailureReported_) {
            statusFailureReported_ = true;
            emit clientModel->message(tr("Node Status"), tr("Status refresh failed [status_read_failed]. The last snapshot is retained; refresh will retry."), 2);
        }
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (now - lastStatusRequestMs_ < 2000) return;
    lastStatusRequestMs_ = now;
    statusSnapshot_ = std::make_shared<geocoin::node::NodeStatus>();
    statusSnapshotGeneration_ = statusGeneration_;
    const auto snapshot = statusSnapshot_;
    const auto info = nodeComponents_.services.info;
    if (!info) return;
    statusPending_ = statusPollAction_.start([info, snapshot]() {
        *snapshot = info->get_status();
    });
}

void GeoCoinApplication::shutdownFailed(const QString& error)
{
    if (!shutdownRequested) return;
    returnValue = 1;
    qCritical().noquote() << error;
    auto* message = new QMessageBox(QMessageBox::Critical, tr("Shutdown Could Not Finish"),
        error + tr("\nThe node and database remain owned and locked. Retry shutdown to complete cleanup."),
        QMessageBox::Retry);
    message->setTextFormat(Qt::PlainText);
    message->setWindowModality(Qt::NonModal);
    message->setWindowFlags(Qt::Dialog | Qt::CustomizeWindowHint | Qt::WindowTitleHint);
    message->setAttribute(Qt::WA_DeleteOnClose);
    connect(message, &QMessageBox::finished, this, [this](int) {
        if (!coreShutdownQueued_) {
            if (walletModel) walletModel->beginQuiesce();
            if (shutdownPollTimer_) shutdownPollTimer_->start();
        } else if (executor && coreThread && coreThread->isRunning()) {
            emit requestedShutdown();
        }
    });
    message->show();
    emit shutdownError(error);
}

void GeoCoinApplication::handleRunawayException(const QString &message)
{
    if (shutdownRequested) return;
    if (smokeTestMode_) {
        qCritical() << "GeoCoin fatal error during smoke mode:" << message;
    } else {
        QMessageBox::critical(nullptr, tr("GeoCoin"),
            tr("A fatal error occurred. GeoCoin can no longer continue safely and will quit.") +
            QString("\n\n") + message);
    }
    returnValue = 1;
    requestShutdown();
}
