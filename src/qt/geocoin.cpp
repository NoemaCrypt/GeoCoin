// Copyright (c) 2011-2014 The Bitcoin developers
// Copyright (c) 2025 The GeoCoin developers
// Distributed under the MIT software license

#include "geocoinapplication.h"
#include "networkstyle.h"
#include "intro.h"
#include "guiutil.h"
#include "geocoin/utils/version.hpp"
#include "geocoin/wallet/wallet.hpp"

#include <QDebug>
#include <QSettings>
#include <QStandardPaths>
#include <QPalette>
#include <QColor>
#include <QMessageBox>
#include <QInputDialog>
#include <QLineEdit>
#include <QFileDialog>
#include <QLockFile>
#ifdef GEOCOIN_NATIVE_MACOS
#include "GeoCoinNativeFrontend.h"
#endif
#include <QDir>
#include <QTemporaryDir>
#include <QFile>
#include <QFileInfo>
#include <QStyle>
#include <QStyleFactory>
#include <QAbstractItemView>
#include <QAbstractScrollArea>
#include <QEvent>
#include <QPointer>
#include <QTextStream>
#include <QDateTime>
#include <QTimer>
#include <QCoreApplication>
#include <QIcon>
#include <QProcessEnvironment>
#ifndef _WIN32
#include <QSocketNotifier>
#include <fcntl.h>
#include <unistd.h>
#endif
#include <atomic>
#include <cerrno>
#include <memory>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#endif

#ifdef GEOCOIN_QT_STATIC_PLUGINS
#include <QtPlugin>
Q_IMPORT_PLUGIN(QWindowsIntegrationPlugin)
Q_IMPORT_PLUGIN(QOffscreenIntegrationPlugin)
Q_IMPORT_PLUGIN(QICOPlugin)
#endif

// Async-signal-safe shutdown signaling primitives
static volatile std::sig_atomic_t g_shutdownRequested = 0;
#ifndef _WIN32
static std::atomic<int> g_shutdownPipeWriteFd{-1};
#endif

namespace {
QPalette createGeoCoinLightPalette()
{
    QPalette palette;
    const QColor window("#F5F5DC");
    const QColor base("#FFFFFF");
    const QColor button("#E0E0E0");
    const QColor text("#000000");
    const QColor disabledText("#606060");
    const QColor highlight("#4A90E2");

    for (QPalette::ColorGroup group : {QPalette::Active, QPalette::Inactive, QPalette::Disabled}) {
        const QColor groupText = (group == QPalette::Disabled) ? disabledText : text;
        palette.setColor(group, QPalette::Window, window);
        palette.setColor(group, QPalette::WindowText, groupText);
        palette.setColor(group, QPalette::Base, base);
        palette.setColor(group, QPalette::AlternateBase, window);
        palette.setColor(group, QPalette::Text, groupText);
        palette.setColor(group, QPalette::Button, button);
        palette.setColor(group, QPalette::ButtonText, groupText);
        palette.setColor(group, QPalette::BrightText, QColor("#FFFFFF"));
        palette.setColor(group, QPalette::Highlight, highlight);
        palette.setColor(group, QPalette::HighlightedText, QColor("#FFFFFF"));
        palette.setColor(group, QPalette::Link, highlight);
        palette.setColor(group, QPalette::LinkVisited, QColor("#9B59B6"));
    }

    return palette;
}

#ifndef _WIN32
QPalette createGeoCoinDarkPalette()
{
    QPalette palette;
    const QColor window("#0C121D");
    const QColor base("#101724");
    const QColor button("#1B2536");
    const QColor text("#F8EBD0");
    const QColor disabledText("#7A8496");
    const QColor highlight("#4A90E2");

    for (QPalette::ColorGroup group : {QPalette::Active, QPalette::Inactive, QPalette::Disabled}) {
        const QColor groupText = (group == QPalette::Disabled) ? disabledText : text;
        palette.setColor(group, QPalette::Window, window);
        palette.setColor(group, QPalette::WindowText, groupText);
        palette.setColor(group, QPalette::Base, base);
        palette.setColor(group, QPalette::AlternateBase, QColor("#141D2D"));
        palette.setColor(group, QPalette::Text, groupText);
        palette.setColor(group, QPalette::Button, button);
        palette.setColor(group, QPalette::ButtonText, groupText);
        palette.setColor(group, QPalette::BrightText, QColor("#FFFFFF"));
        palette.setColor(group, QPalette::Highlight, highlight);
        palette.setColor(group, QPalette::HighlightedText, QColor("#FFFFFF"));
        palette.setColor(group, QPalette::Link, QColor("#F0C975"));
        palette.setColor(group, QPalette::LinkVisited, QColor("#D6A84F"));
    }

    return palette;
}

QString geoCoinFileDialogStyleSheet(bool dark)
{
    const QString winBg = dark ? QStringLiteral("#0C121D") : QStringLiteral("#F5F5DC");
    const QString txt = dark ? QStringLiteral("#F8EBD0") : QStringLiteral("#000000");
    const QString viewBg = dark ? QStringLiteral("#101724") : QStringLiteral("#FFFFFF");
    const QString border = dark ? QStringLiteral("rgba(214, 168, 79, 165)") : QStringLiteral("#999999");
    const QString hdrBg = dark ? QStringLiteral("#1A2434") : QStringLiteral("#E0E0E0");
    const QString btnBg = dark ? QStringLiteral("#1C273A") : QStringLiteral("#E0E0E0");
    const QString btnHover = dark ? QStringLiteral("#2A3850") : QStringLiteral("#D0D0D0");
    const QString scrollBg = dark ? QStringLiteral("#0E1522") : QStringLiteral("#F0F0F0");
    const QString handleBg = dark ? QStringLiteral("#3C4B66") : QStringLiteral("#C0C0C0");

    return QStringLiteral(
        "QFileDialog, QFileDialog * { background-color: %1; color: %2; }"
        "QFileDialog QFrame, QFileDialog QSplitter, QFileDialog QStackedWidget, QFileDialog QScrollArea, QFileDialog QWidget { background-color: %1; color: %2; }"
        "QFileDialog QSplitter::handle { background-color: %4; }"
        "QFileDialog QAbstractScrollArea { background-color: %3; color: %2; border: 1px solid %4; }"
        "QFileDialog QAbstractItemView, QFileDialog QListView, QFileDialog QTreeView, QFileDialog QTableView { background-color: %3; color: %2; alternate-background-color: %3; selection-background-color: #4A90E2; selection-color: #FFFFFF; }"
        "QFileDialog QAbstractItemView::item, QFileDialog QListView::item, QFileDialog QTreeView::item, QFileDialog QTableView::item { background-color: %3; color: %2; padding: 3px 6px; }"
        "QFileDialog QAbstractItemView::item:selected, QFileDialog QListView::item:selected, QFileDialog QTreeView::item:selected, QFileDialog QTableView::item:selected { background-color: #4A90E2; color: #FFFFFF; }"
        "QFileDialog QHeaderView { background-color: %5; color: %2; min-height: 28px; }"
        "QFileDialog QHeaderView::section { background-color: %5; color: %2; border: 1px solid %4; padding: 5px 8px; min-height: 24px; font-weight: 700; }"
        "QFileDialog QLineEdit, QFileDialog QComboBox { background-color: %3; color: %2; border: 1px solid %4; padding: 4px 6px; min-height: 24px; border-radius: 4px; }"
        "QFileDialog QComboBox QAbstractItemView { background-color: %3; color: %2; selection-background-color: #4A90E2; selection-color: #FFFFFF; }"
        "QFileDialog QPushButton, QFileDialog QToolButton { background-color: %6; color: %2; border: 1px solid %4; padding: 4px 12px; min-height: 24px; border-radius: 4px; }"
        "QFileDialog QPushButton:hover, QFileDialog QToolButton:hover { background-color: %7; }"
        "QFileDialog QDialogButtonBox { background-color: %1; }"
        "QFileDialog QScrollBar:vertical { background-color: %8; width: 12px; }"
        "QFileDialog QScrollBar::handle:vertical { background-color: %9; border-radius: 6px; }"
        "QFileDialog QScrollBar:horizontal { background-color: %8; height: 12px; }"
        "QFileDialog QScrollBar::handle:horizontal { background-color: %9; border-radius: 6px; }"
    ).arg(winBg, txt, viewBg, border, hdrBg, btnBg, btnHover, scrollBg, handleBg);
}

void applyPaletteToWidget(QWidget* widget, const QPalette& palette)
{
    if (!widget) {
        return;
    }
    widget->setPalette(palette);
    widget->setAutoFillBackground(true);
    widget->setAttribute(Qt::WA_StyledBackground, true);
}

void applyFileDialogTheme(QWidget* root)
{
    if (!root) {
        return;
    }

    const bool dark = GUIUtil::isDarkTheme();
    const QPalette activePalette = dark ? createGeoCoinDarkPalette() : createGeoCoinLightPalette();
    const QString viewCss = dark
        ? QStringLiteral("background-color: #101724; color: #F8EBD0;")
        : QStringLiteral("background-color: #FFFFFF; color: #000000;");
    const QString itemViewCss = dark
        ? QStringLiteral(
              "QAbstractItemView { background-color: #101724; color: #F8EBD0; alternate-background-color: #141D2D; selection-background-color: #4A90E2; selection-color: #FFFFFF; }"
              "QAbstractItemView::item { background-color: transparent; color: #F8EBD0; padding: 3px 6px; }"
              "QAbstractItemView::item:selected { background-color: #4A90E2; color: #FFFFFF; }")
        : QStringLiteral(
              "QAbstractItemView { background-color: #FFFFFF; color: #000000; alternate-background-color: #FFFFFF; selection-background-color: #4A90E2; selection-color: #FFFFFF; }"
              "QAbstractItemView::item { background-color: #FFFFFF; color: #000000; padding: 3px 6px; }"
              "QAbstractItemView::item:selected { background-color: #4A90E2; color: #FFFFFF; }");

    root->setStyleSheet(geoCoinFileDialogStyleSheet(dark));
    applyPaletteToWidget(root, activePalette);

    const QList<QWidget*> widgets = root->findChildren<QWidget*>();
    for (QWidget* widget : widgets) {
        applyPaletteToWidget(widget, activePalette);
    }

    const QList<QAbstractScrollArea*> scrollAreas = root->findChildren<QAbstractScrollArea*>();
    for (QAbstractScrollArea* area : scrollAreas) {
        applyPaletteToWidget(area, activePalette);
        if (QWidget* viewport = area->viewport()) {
            applyPaletteToWidget(viewport, activePalette);
            viewport->setStyleSheet(viewCss);
        }
    }

    const QList<QAbstractItemView*> itemViews = root->findChildren<QAbstractItemView*>();
    for (QAbstractItemView* view : itemViews) {
        applyPaletteToWidget(view, activePalette);
        view->setStyleSheet(itemViewCss);
        if (QWidget* viewport = view->viewport()) {
            applyPaletteToWidget(viewport, activePalette);
            viewport->setStyleSheet(viewCss);
        }
    }
}

void applyToolTipTheme(QWidget* tooltip)
{
    if (!tooltip) {
        return;
    }

    const bool dark = GUIUtil::isDarkTheme();
    const QColor background(dark ? QStringLiteral("#1A202B") : QStringLiteral("#FFF8E8"));
    const QColor foreground(dark ? QStringLiteral("#F8EBD0") : QStringLiteral("#17110A"));
    const QColor border(dark ? QStringLiteral("#D6A84F") : QStringLiteral("#977E53"));
    QPalette palette = tooltip->palette();
    palette.setColor(QPalette::Window, background);
    palette.setColor(QPalette::WindowText, foreground);
    palette.setColor(QPalette::ToolTipBase, background);
    palette.setColor(QPalette::ToolTipText, foreground);
    tooltip->setPalette(palette);
    tooltip->setStyleSheet(QStringLiteral(
        "background-color: %1; color: %2; border: 1px solid %3; padding: 5px; border-radius: 6px;")
        .arg(background.name(), foreground.name(), border.name()));
    tooltip->setAttribute(Qt::WA_StyledBackground, true);
}

class LightFileDialogThemeFilter final : public QObject
{
public:
    explicit LightFileDialogThemeFilter(QObject* parent = nullptr)
        : QObject(parent)
    {
    }

protected:
    bool eventFilter(QObject* watched, QEvent* event) override
    {
        if (!event || event->type() != QEvent::Show) {
            return QObject::eventFilter(watched, event);
        }

        QWidget* widget = qobject_cast<QWidget*>(watched);
        if (!widget) {
            return QObject::eventFilter(watched, event);
        }

        QWidget* window = widget->window();
        if (!window) {
            return QObject::eventFilter(watched, event);
        }

        if (window->windowType() == Qt::ToolTip) {
            applyToolTipTheme(window);
            return QObject::eventFilter(watched, event);
        }

        if (!qobject_cast<QFileDialog*>(window)) {
            return QObject::eventFilter(watched, event);
        }

        const QString theme = GUIUtil::currentTheme();
        if (window->property("geocoinFileDialogTheme").toString() == theme) {
            return QObject::eventFilter(watched, event);
        }

        window->setProperty("geocoinFileDialogTheme", theme);
        QPointer<QWidget> dialog(window);
        QTimer::singleShot(0, window, [dialog]() {
            if (!dialog) {
                return;
            }
            applyFileDialogTheme(dialog);
        });

        return QObject::eventFilter(watched, event);
    }
};
#endif
}

static bool argvHasSmokeTest(int argc, char *argv[])
{
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--smoke-test" ||
            std::string(argv[i]) == "--gui-e2e-test" ||
            std::string(argv[i]) == "--ui-layout-test") {
            return true;
        }
    }
    return false;
}

static void writeEarlySmokeTrace(bool enabled, const char* message)
{
    if (!enabled || std::getenv("GEOCOIN_QT_SMOKE_TRACE") == nullptr) {
        return;
    }

    const char* temp = std::getenv("TEMP");
    if (!temp || !*temp) {
        temp = std::getenv("TMP");
    }
    if (!temp || !*temp) {
        return;
    }

    std::ofstream out(std::string(temp) + "\\geocoin-core-smoke.log", std::ios::app);
    if (out) {
        out << "early " << message << '\n';
    }
}

static void writeSmokeTrace(bool enabled, const QString& message)
{
    if (!enabled || !qEnvironmentVariableIsSet("GEOCOIN_QT_SMOKE_TRACE")) {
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


// Signal handler for Ctrl+C (SIGINT) and SIGTERM (strictly async-signal-safe)
static void handleShutdownSignal(int)
{
#ifndef _WIN32
    const int savedErrno = errno;
    const int fd = g_shutdownPipeWriteFd.load(std::memory_order_relaxed);
    if (fd >= 0) {
        const char byte = 1;
        const ssize_t written = ::write(fd, &byte, 1);
        (void)written;
    } else {
        g_shutdownRequested = 1;
    }
    errno = savedErrno;
#else
    g_shutdownRequested = 1;
#endif
}

namespace {
#ifndef _WIN32
bool configureShutdownPipeFd(int fd)
{
    const int fdFlags = ::fcntl(fd, F_GETFD);
    if (fdFlags < 0 || ::fcntl(fd, F_SETFD, fdFlags | FD_CLOEXEC) != 0) {
        return false;
    }
    const int flFlags = ::fcntl(fd, F_GETFL);
    if (flFlags < 0 || ::fcntl(fd, F_SETFL, flFlags | O_NONBLOCK) != 0) {
        return false;
    }
    return true;
}
#endif

class ShutdownSignalGuard final
{
public:
    explicit ShutdownSignalGuard(GeoCoinApplication& app)
    {
        g_shutdownRequested = 0;
        bool useTimerFallback = true;
#ifndef _WIN32
        int fds[2] = {-1, -1};
        if (::pipe(fds) == 0) {
            if (configureShutdownPipeFd(fds[0]) && configureShutdownPipeFd(fds[1])) {
                readFd_ = fds[0];
                writeFd_ = fds[1];
                g_shutdownPipeWriteFd.store(writeFd_, std::memory_order_release);
                notifier_ = new QSocketNotifier(readFd_, QSocketNotifier::Read, &app);
                QObject::connect(notifier_, &QSocketNotifier::activated, &app, [this, &app]() {
                    if (readFd_ >= 0) {
                        char buf[64];
                        while (::read(readFd_, buf, sizeof(buf)) > 0) {
                        }
                    }
                    if (notifier_) {
                        notifier_->setEnabled(false);
                    }
                    app.requestShutdown();
                });
                useTimerFallback = false;
            } else {
                ::close(fds[0]);
                ::close(fds[1]);
            }
        }
#endif
        if (useTimerFallback) {
            pollTimer_ = new QTimer(&app);
            pollTimer_->setInterval(100);
            QObject::connect(pollTimer_, &QTimer::timeout, &app, [this, &app]() {
                if (g_shutdownRequested != 0) {
                    g_shutdownRequested = 0;
                    if (pollTimer_) {
                        pollTimer_->stop();
                    }
                    app.requestShutdown();
                }
            });
            pollTimer_->start();
        }

#ifndef _WIN32
        struct sigaction sa{};
        sa.sa_handler = handleShutdownSignal;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESTART;
        ::sigaction(SIGINT, &sa, nullptr);
        ::sigaction(SIGTERM, &sa, nullptr);
#else
        std::signal(SIGINT, handleShutdownSignal);
        std::signal(SIGTERM, handleShutdownSignal);
#endif
    }

    ~ShutdownSignalGuard()
    {
#ifndef _WIN32
        struct sigaction sa{};
        sa.sa_handler = SIG_DFL;
        sigemptyset(&sa.sa_mask);
        ::sigaction(SIGINT, &sa, nullptr);
        ::sigaction(SIGTERM, &sa, nullptr);
        g_shutdownPipeWriteFd.exchange(-1, std::memory_order_acq_rel);
        if (notifier_) {
            notifier_->setEnabled(false);
            delete notifier_;
            notifier_ = nullptr;
        }
        if (readFd_ >= 0) {
            ::close(readFd_);
            readFd_ = -1;
        }
        if (writeFd_ >= 0) {
            ::close(writeFd_);
            writeFd_ = -1;
        }
#else
        std::signal(SIGINT, SIG_DFL);
        std::signal(SIGTERM, SIG_DFL);
#endif
        if (pollTimer_) {
            pollTimer_->stop();
            delete pollTimer_;
            pollTimer_ = nullptr;
        }
        g_shutdownRequested = 0;
    }

    ShutdownSignalGuard(const ShutdownSignalGuard&) = delete;
    ShutdownSignalGuard& operator=(const ShutdownSignalGuard&) = delete;

private:
#ifndef _WIN32
    int readFd_ = -1;
    int writeFd_ = -1;
    QPointer<QSocketNotifier> notifier_;
#endif
    QPointer<QTimer> pollTimer_;
};
} // namespace

int main(int argc, char *argv[])
{
    if (argc == 2 && std::string(argv[1]) == "--version") {
        std::printf("GeoCoin Core %s\n", geocoin::version::APPLICATION);
        return 0;
    }
#ifdef _WIN32
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
#endif

#ifdef GEOCOIN_NATIVE_MACOS
    // Finder does not provide a terminal; CLI help exits before window setup.
    for (int i = 1; i < argc; ++i) {
        const std::string arg(argv[i]);
        if (arg == "--help" || arg == "-help" || arg == "-h") {
            std::printf(
                "Usage: geocoin-core [options]\n"
                "  -addnode <ip:port>|-addnode=<ip:port>       add a node to connect to\n"
                "  -connect <ip:port>|-connect=<ip:port>       connect to specified peers only\n"
                "  -no-auto-connect                            disable automatic peer bootstrap\n"
                "  -wallet <path>|--wallet=<path>              open a specific wallet\n"
                "  --data-dir <path>|--data-dir=<path>         data directory\n"
                "  --network <degree|degree-test|degree-load>  network (default degree)\n"
                "  --p2p-port <port>                           P2P port\n"
                "  --activation-manifest <path>                activation manifest\n"
                "  --mining-sha256 <auto|native|legacy|openssl> SHA256 miner backend (auto->native on Apple Silicon)\n"
                "  --smoke-test|--gui-e2e-test|--ui-layout-test  headless GUI test modes\n"
                "  -platform offscreen                         Qt platform plugin (tests)\n");
            std::fflush(stdout);
            return 0;
        }
    }
#endif

    const bool earlySmokeTest = argvHasSmokeTest(argc, argv);
    writeEarlySmokeTrace(earlySmokeTest, "before QApplication");

    QTemporaryDir testSettingsDir;
    // These must outlive the application, its core thread and every DB owner.
    QTemporaryDir smokeTempDir;
    std::unique_ptr<QLockFile> instanceLock;
    if (earlySmokeTest) {
        if (!testSettingsDir.isValid()) {
            return 1;
        }
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, testSettingsDir.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, testSettingsDir.path());
        QStandardPaths::setTestModeEnabled(true);
    }

#ifndef GEOCOIN_NATIVE_MACOS
#ifndef _WIN32
    // Linux fallback keeps bundled dialogs independent from the host OS theme.
    QCoreApplication::setAttribute(Qt::AA_DontUseNativeDialogs);
#endif
#endif

    // Создаем приложение и запускаем основной GUI-цикл.
    GeoCoinApplication app(argc, argv);
    ShutdownSignalGuard shutdownSignalGuard(app);
    writeEarlySmokeTrace(earlySmokeTest, "after QApplication");
#ifndef GEOCOIN_NATIVE_MACOS
#ifndef _WIN32
    app.installEventFilter(new LightFileDialogThemeFilter(&app));
#endif
#endif
    bool smokeTest = false;
    bool guiE2eTest = false;
    QString explicitDataDir;
    QString explicitWalletPath;
    QString selectedNetwork = QStringLiteral("degree");
    quint16 selectedP2pPort = 0;
    QString activationManifest;

    // Parse command line arguments
    QStringList args = app.arguments();
    for (int i = 1; i < args.size(); i++) {
        QString arg = args[i];

        // Handle -addnode=<ip:port>
        if (arg.startsWith("-addnode=")) {
            QString node = arg.mid(9); // Skip "-addnode="
            app.addNode(node);
        }
        // Handle -addnode <ip:port> (two arguments)
        else if (arg == "-addnode" && i + 1 < args.size()) {
            QString node = args[++i];
            app.addNode(node);
        }

        // Handle -connect=<ip:port>
        else if (arg.startsWith("-connect=")) {
            QString node = arg.mid(9);
            app.addConnectPeer(node);
        }
        // Handle -connect <ip:port>
        else if (arg == "-connect" && i + 1 < args.size()) {
            QString node = args[++i];
            app.addConnectPeer(node);
        }

        // Handle -no-auto-connect
        else if (arg == "-no-auto-connect") {
            app.setNoAutoConnect(true);
        }
        else if (arg == "--smoke-test") {
            smokeTest = true;
            app.setNoAutoConnect(true);
        }
        else if (arg == "--ui-layout-test") {
            smokeTest = true;
            app.setNoAutoConnect(true);
            app.setProperty("geocoinUiLayoutTest", true);
        }
        else if (arg == "--gui-e2e-test") {
            guiE2eTest = true;
        }
        else if (arg.startsWith("--wallet=") || arg.startsWith("-wallet=")) {
            explicitWalletPath = arg.mid(arg.indexOf(QLatin1Char('=')) + 1);
            if (explicitWalletPath.isEmpty()) { qCritical() << "--wallet requires a filename"; return 1; }
        }
        else if (arg == "--wallet" || arg == "-wallet") {
            if (i + 1 >= args.size() || args[i + 1].startsWith(QLatin1Char('-'))) {
                qCritical() << "--wallet requires a filename";
                return 1;
            }
            explicitWalletPath = args[++i];
        }
        else if (arg.startsWith("--network=") || arg == "--network") {
            if (arg == "--network" && i + 1 >= args.size()) return 1;
            selectedNetwork = arg == "--network" ? args[++i] : arg.mid(QStringLiteral("--network=").size());
            if (selectedNetwork == "loadnet") selectedNetwork = QStringLiteral("degree-load");
            if (selectedNetwork == "testnet") selectedNetwork = QStringLiteral("degree-test");
            if (selectedNetwork == "mainnet") selectedNetwork = QStringLiteral("degree");
            if (selectedNetwork != "degree" && selectedNetwork != "degree-test" && selectedNetwork != "degree-load") {
                qCritical() << "Invalid --network";
                return 1;
            }
        }
        else if (arg.startsWith("--p2p-port=") || arg == "--p2p-port") {
            if (arg == "--p2p-port" && i + 1 >= args.size()) return 1;
            bool ok = false;
            const uint port = (arg == "--p2p-port" ? args[++i] : arg.mid(QStringLiteral("--p2p-port=").size())).toUInt(&ok);
            if (!ok || port == 0 || port > 65535) { qCritical() << "Invalid --p2p-port"; return 1; }
            selectedP2pPort = static_cast<quint16>(port);
        }
        else if (arg.startsWith("--activation-manifest=") || arg == "--activation-manifest") {
            if (arg == "--activation-manifest" && i + 1 >= args.size()) return 1;
            activationManifest = arg == "--activation-manifest" ? args[++i] : arg.mid(QStringLiteral("--activation-manifest=").size());
            if (activationManifest.isEmpty()) return 1;
        }
        else if (arg.startsWith("--data-dir=")) {
            explicitDataDir = arg.mid(QStringLiteral("--data-dir=").size());
        }
        else if (arg == "--data-dir" && i + 1 < args.size()) {
            explicitDataDir = args[++i];
        }
        else if (arg.startsWith("--mining-sha256=")) {
            app.setMiningSha256Backend(arg.mid(QStringLiteral("--mining-sha256=").size()));
        }
        else if (arg == "--mining-sha256" && i + 1 < args.size()) {
            app.setMiningSha256Backend(args[++i]);
        }
    }
    const QString envMiningSha256 = QProcessEnvironment::systemEnvironment()
        .value(QStringLiteral("GEOCOIN_MINING_SHA256"));
    if (!envMiningSha256.isEmpty()) {
        app.setMiningSha256Backend(envMiningSha256);
    }

    // Application identification
    QApplication::setOrganizationName("GeoCoin");
    QApplication::setOrganizationDomain("geocoin.org");
    QApplication::setApplicationName("GeoCoin Core");
    QApplication::setApplicationVersion(QString::fromLatin1(geocoin::version::APPLICATION));
    QApplication::setWindowIcon(QIcon(QStringLiteral(":/icons/geocoin")));

    if (QStyle* fusionStyle = QStyleFactory::create(QStringLiteral("Fusion"))) {
        app.setStyle(fusionStyle);
    }

    // Apply UI language from settings before creating windows
    app.applyLanguageFromSettings();

    GUIUtil::applyApplicationTheme(&app, GUIUtil::currentTheme());

    app.setSmokeTestMode(smokeTest);
    app.setGuiE2eTestMode(guiE2eTest);

    QString dataDir;
    if (smokeTest || guiE2eTest) {
        if (!explicitDataDir.isEmpty() && !app.property("geocoinUiLayoutTest").toBool()) {
            dataDir = explicitDataDir;
            QDir().mkpath(dataDir);
        } else {
            smokeTempDir.setAutoRemove(true);
            if (!smokeTempDir.isValid()) {
                qCritical() << "Failed to create temporary data directory for GUI smoke test";
                return 1;
            }
            dataDir = smokeTempDir.path();
        }
    } else if (!explicitDataDir.isEmpty()) {
        QDir dir(explicitDataDir);
        if (!dir.exists() && !dir.mkpath(".")) {
            QMessageBox::critical(
                nullptr,
                QObject::tr("GeoCoin"),
                QObject::tr("Error: Cannot create data directory:\n%1").arg(explicitDataDir)
            );
            return 1;
        }
        dataDir = explicitDataDir;
    } else {
        // Pick data directory (shows dialog on first run)
#ifdef GEOCOIN_NATIVE_MACOS
        dataDir = geoCoinPickNativeDataDirectory();
#else
        dataDir = Intro::pickDataDirectory();
#endif
    }
    if (dataDir.isEmpty()) {
        return 0;
    }

    dataDir = QDir(dataDir).canonicalPath();
    instanceLock = std::make_unique<QLockFile>(QDir(dataDir).filePath(QStringLiteral("geocoin-core.lock")));
    instanceLock->setStaleLockTime(0);
    if (!instanceLock->tryLock(0)) {
        QMessageBox::critical(
            nullptr,
            QObject::tr("GeoCoin"),
            QObject::tr("GeoCoin Core is already running.")
        );
        return 0;
    }

    app.setStartupWalletPath(explicitWalletPath);
    app.setNetwork(selectedNetwork);
    app.setP2pPort(selectedP2pPort);
    app.setActivationManifestPath(activationManifest);
    QString startupWalletPassword = qEnvironmentVariable("GEOCOIN_QT_WALLET_PASSWORD");
    app.setStartupWalletPassword(std::move(startupWalletPassword));
    GUIUtil::cleanseQString(startupWalletPassword);

    app.setDataDirectory(dataDir);
    if (smokeTest) {
        app.setProperty("geocoinTestDataDirectory", dataDir);
    }

    // Create network style
    std::unique_ptr<NetworkStyle> networkStyle(new NetworkStyle("GeoCoin", 0, 0, ""));

    try {
        // Create main window (no splash screen - sync shown in status bar)
        writeSmokeTrace(smokeTest, QStringLiteral("before createWindow"));
        app.createWindow(networkStyle.get());
        writeSmokeTrace(smokeTest, QStringLiteral("after createWindow"));

        if (smokeTest) {
            QTimer::singleShot(app.property("geocoinUiLayoutTest").toBool() ? 180000 : 20000, &app, [&app]() {
                if (app.isSmokeTestMode()) {
                    app.exit(3);
                }
            });
            writeSmokeTrace(smokeTest, QStringLiteral("before requestGuiSmokeTest"));
            app.requestGuiSmokeTest();
            writeSmokeTrace(smokeTest, QStringLiteral("after requestGuiSmokeTest"));
        } else {
            // Request initialization (starts background thread)
            app.requestInitialize();
        }

        // Run event loop (will exit when quit() is called after shutdown completes)
        writeSmokeTrace(smokeTest, QStringLiteral("before app.exec"));
        const int eventLoopResult = app.exec();
        writeSmokeTrace(smokeTest, QStringLiteral("after app.exec result=%1").arg(eventLoopResult));
        return eventLoopResult == 0 ? app.getReturnValue() : eventLoopResult;

    } catch (const std::exception& e) {
        app.handleRunawayException(QString::fromStdString(e.what()));
        return 1;
    }
}
