#include "test_utils.hpp"
#include "addresstablemodel.h"
#include "guiutil.h"
#include "corporatepage.h"
#include "miningpage.h"
#include "multisigpage.h"
#include "nftpage.h"
#include "overviewpage.h"
#include "receivecoinspage.h"
#include "sendcoinspage.h"
#include "transactionpage.h"
#include "transactiontablemodel.h"
#include "walletmodel.h"
#include "geocoin/consensus/consensus.hpp"
#include "geocoin/consensus/chainparams.hpp"
#include "geocoin/core/transaction.hpp"
#include "geocoin/crypto/addresses.hpp"
#include "geocoin/utils/bytes.hpp"
#include "geocoin/utils/secret_file.hpp"
#include "geocoin/wallet/address_funds.hpp"
#include "geocoin/wallet/multisig.hpp"
#include "geocoin/wallet/wallet.hpp"
#include "wallet_state_fixture.hpp"

#include <QApplication>
#include <QButtonGroup>
#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QImage>
#include <QUrl>
#include <QFile>
#include <QInputDialog>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryFile>
#include <QEvent>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRadioButton>
#include <QTemporaryDir>
#include <QTextEdit>
#include <QThread>
#include <QTimer>
#include <QElapsedTimer>
#include <QSettings>
#include <QStandardPaths>

#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

class DialogLog {
public:
    explicit DialogLog(const QString& path) : path_(path) {}

    void clear()
    {
        QFile file(path_);
        file.open(QIODevice::WriteOnly | QIODevice::Truncate);
    }

    QString text() const
    {
        QFile file(path_);
        if (!file.open(QIODevice::ReadOnly)) {
            return {};
        }
        return QString::fromUtf8(file.readAll());
    }

private:
    QString path_;
};

QPushButton* findButton(QWidget& page, const QString& text)
{
    for (QPushButton* button : page.findChildren<QPushButton*>()) {
        if (button->text() == text) {
            return button;
        }
    }
    return nullptr;
}

QLabel* findLabelContaining(QWidget& page, const QString& fragment)
{
    for (QLabel* label : page.findChildren<QLabel*>()) {
        if (label->text().contains(fragment)) {
            return label;
        }
    }
    return nullptr;
}

QLineEdit* findLineEdit(QWidget& page, const QString& placeholderFragment)
{
    for (QLineEdit* edit : page.findChildren<QLineEdit*>()) {
        if (edit->placeholderText().contains(placeholderFragment)) {
            return edit;
        }
    }
    return nullptr;
}

void clickButton(QWidget& page, const QString& text)
{
    QPushButton* button = findButton(page, text);
    geocoin::test::expect(button != nullptr, "button exists: " + text.toStdString());
    button->click();
}

template <typename Callback>
void driveNextInputDialog(Callback&& callback)
{
    auto remainingAttempts = std::make_shared<int>(50);
    auto poll = std::make_shared<std::function<void()>>();
    auto cb = std::make_shared<std::decay_t<Callback>>(std::forward<Callback>(callback));
    *poll = [remainingAttempts, poll, cb]() {
        if (auto* dialog = qobject_cast<QInputDialog*>(QApplication::activeModalWidget())) {
            auto callbackCopy = cb;
            *poll = nullptr;
            (*callbackCopy)(dialog);
            return;
        }
        if (--(*remainingAttempts) > 0) {
            QTimer::singleShot(10, *poll);
        } else {
            *poll = nullptr;
        }
    };
    QTimer::singleShot(0, *poll);
}

void checkAmountAndConfirmationRules()
{
    qint64 parsed = -1;
    qint64 added = 0;
    geocoin::test::expect(GUIUtil::parseAmount(QStringLiteral("0"), parsed) && parsed == 0, "parse zero");
    geocoin::test::expect(GUIUtil::parseAmount(QStringLiteral("0.00000001"), parsed) && parsed == 1, "parse one angle");
    geocoin::test::expect(
        GUIUtil::parseAmount(QStringLiteral("1.00000001"), parsed) && parsed == 100000001,
        "parse one coin plus one angle");
    geocoin::test::expect(!GUIUtil::parseAmount(QStringLiteral("-1"), parsed), "reject a negative amount");
    geocoin::test::expect(!GUIUtil::parseAmount(QStringLiteral("1e-8"), parsed), "reject scientific notation");
    geocoin::test::expect(
        GUIUtil::formatAmount(std::numeric_limits<qint64>::max()) == QStringLiteral("92233720368.54775807"),
        "format the maximum amount");
    geocoin::test::expect(GUIUtil::addAmounts(1, 2, added) && added == 3, "add amounts");
    geocoin::test::expect(!GUIUtil::addAmounts(std::numeric_limits<qint64>::max(), 1, added), "reject amount overflow");

    geocoin::test::expect(TransactionTableModel::confirmationCount(0, 100, false) == 0, "mempool tx has no confirmations");
    geocoin::test::expect(TransactionTableModel::confirmationCount(0, 100, true) == 1, "genesis coinbase is confirmed");
    geocoin::test::expect(TransactionTableModel::confirmationCount(95, 100, false) == 6, "confirmation depth counts the block itself");
}

void checkSpendableOutputsMatchTheWalletRule()
{
    geocoin::state::UTXO utxo;
    utxo.value = 1;
    utxo.height = 0;
    geocoin::test::expect(geocoin::wallet::utxo_is_spendable(utxo, 0), "a confirmed non-coinbase output is spendable");

    utxo.is_coinbase = true;
    geocoin::test::expect(!geocoin::wallet::utxo_is_spendable(utxo, 0), "a fresh coinbase is immature");
    geocoin::test::expect(
        geocoin::wallet::utxo_is_spendable(utxo, geocoin::consensus::params::COINBASE_MATURITY - 1),
        "a coinbase becomes spendable at maturity");

    utxo.value = 0;
    geocoin::test::expect(!geocoin::wallet::utxo_is_spendable(utxo, 1000), "a zero-value output is not spendable");

    utxo.value = 1;
    utxo.is_coinbase = false;
    utxo.height = 5;
    geocoin::test::expect(!geocoin::wallet::utxo_is_spendable(utxo, 4), "an output above the chain tip is not spendable");

    geocoin::core::Transaction pending;
    geocoin::core::TxInput input;
    input.vout = 3;
    pending.inputs.push_back(input);
    const geocoin::wallet::PendingSpendIndex reserved(std::span<const geocoin::core::Transaction>(&pending, 1));
    geocoin::test::expect(reserved.contains(input.prev_tx_hash, 3), "a pending input reserves its outpoint");
    geocoin::test::expect(!reserved.contains(input.prev_tx_hash, 4), "a different output stays free");
}

void checkRelayFees()
{
    const qint64 standard = WalletModel::standardRelayFee(nullptr);
    const qint64 nft = WalletModel::nftRelayFee(nullptr);
    const qint64 smallMultisig = WalletModel::multisigRelayFee(1, nullptr);
    const qint64 largeMultisig = WalletModel::multisigRelayFee(5, nullptr);
    geocoin::test::expect(standard > 0, "a standard payment has a relay fee");
    geocoin::test::expect(nft >= standard, "an NFT fee covers at least a standard payment");
    geocoin::test::expect(smallMultisig >= standard, "a multisig fee covers at least a standard payment");
    geocoin::test::expect(largeMultisig > smallMultisig, "more multisig participants raise the fee");
}

void checkPaymentConfirmation()
{
    using geocoin::test::expect;
    geocoin::wallet::Wallet sender, recipient;
    expect(sender.initialize(geocoin::bytes(32, 17)) && recipient.initialize(geocoin::bytes(32, 18)),
           "initialize confirmation fixture");
    for (const geocoin::Amount remainder : {0, 1, 999, 1000}) {
        auto state = std::make_shared<geocoin::state::ChainState>(std::make_unique<geocoin::state::MemoryStorage>());
        state->set_height(geocoin::consensus::params::COINBASE_MATURITY + 1);
        geocoin::core::Transaction funding;
        funding.outputs.push_back({geocoin::COIN + 3920 + remainder, sender.get_address(), {}});
        geocoin::state::ChainStateTestAccess::seed_funding(*state, funding, 1);
        const auto payment = sender.preview_payment(recipient.get_address(), geocoin::COIN, 3920, state);
        expect(payment.has_value(), "payment can be previewed without signing");
        const QString text = SendCoinsPage::confirmationText(*payment);
        geocoin::core::Transaction signedPayment;
        expect(sender.create_confirmed_payment(*payment, 0, state, signedPayment) ==
                   geocoin::wallet::PaymentCreationResult::CREATED, "payment signs after confirmation");
        const auto fee = state->calculate_transaction_fee(signedPayment);
        expect(text.contains(QStringLiteral("Fee: %1 GC").arg(GUIUtil::formatAmount(fee))) &&
               text.contains(QStringLiteral("Total: %1 GC").arg(GUIUtil::formatAmount(geocoin::COIN + fee))) &&
               text.contains(QString::fromStdString(recipient.get_address().str())),
               "Qt and native macOS display the signed fee, total and recipient");
    }
}

void checkCertificateNetwork()
{
    const auto initial = geocoin::consensus::Params().get_network();
    for (const auto* id : {"degree", "degree-test", "degree-load"}) {
        geocoin::test::expect(geocoin::consensus::SelectParamsByNetworkId(id) &&
                              NFTPage::certificateNetwork() == QString::fromLatin1(id),
                              "the cadastral certificate identifies the active network");
    }
    geocoin::consensus::SelectParams(initial);
}

void checkNftImagePrompt(NFTPage& page, WalletModel& model, DialogLog& dialogs)
{
    using geocoin::test::expect;
    const QString path = model.getDataDirectory() + QStringLiteral("/sample image.bmp");
    QImage image(2, 2, QImage::Format_RGB32);
    image.fill(Qt::green);
    expect(image.save(path), "create a local NFT image");
    const QString uri = QUrl::fromLocalFile(path).toString();
    expect(model.readableNftImagePath(uri) == path &&
           model.readableNftImagePath(QStringLiteral("local://sample image.bmp")) == path,
           "both local URI forms open the same file");
    expect(model.readableNftImagePath(QUrl::fromLocalFile(model.getDataDirectory()).toString()).isEmpty(),
           "a directory is not an NFT image");

    int passwordPrompts = 0;
    int invalidImages = 0;
    QTimer passwordWatcher;
    QObject::connect(&passwordWatcher, &QTimer::timeout, [&] {
        if (auto* prompt = qobject_cast<QInputDialog*>(QApplication::activeModalWidget())) {
            ++passwordPrompts;
            prompt->reject();
        }
    });
    passwordWatcher.start(10);
    QTimer driver;
    QObject::connect(&driver, &QTimer::timeout, [&] {
        auto* dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
        if (!dialog) return;
        driver.stop();
        auto* name = dialog->findChild<QLineEdit*>(QStringLiteral("nftName"));
        auto* edit = dialog->findChild<QLineEdit*>(QStringLiteral("nftImageUri"));
        auto* buttons = dialog->findChild<QDialogButtonBox*>();
        auto* mode = dialog->findChild<QComboBox*>();
        auto* square = findButton(*dialog, QStringLiteral("Auto-fill square"));
        if (name && edit && buttons && mode && square && findLabelContaining(*dialog, QStringLiteral("Image URI *"))) {
            name->setText(QStringLiteral("Fixture"));
            square->click();
            auto* ok = buttons->button(QDialogButtonBox::Ok);
            for (int index : {0, 1}) {
                mode->setCurrentIndex(index);
                for (const auto& invalid : {QString(), QStringLiteral("https://example.invalid/photo.bmp"),
                                            QStringLiteral("local://missing.bmp")}) {
                    dialogs.clear();
                    edit->setText(invalid);
                    ok->click();
                    if (!edit->styleSheet().isEmpty() && passwordPrompts == 0 &&
                        dialogs.text().contains(QStringLiteral("readable local image"))) ++invalidImages;
                }
            }
            mode->setCurrentIndex(0);
            edit->setText(uri);
            ok->click();
        }
        dialog->reject();
    });
    driver.start(10);
    clickButton(page, QStringLiteral("Create NFT / Cadastr"));
    expect(invalidImages == 6 && passwordPrompts == 1,
           "both NFT modes reject missing or remote images before asking for a password");
    expect(QFile::remove(path) && model.readableNftImagePath(uri).isEmpty(),
           "a removed image no longer passes validation");
}

void checkPagesFollowTheWallet(WalletModel& model, DialogLog& dialogs)
{
    SendCoinsPage send;
    ReceiveCoinsPage receive;
    OverviewPage overview;
    MiningPage mining;
    TransactionPage history;
    NFTPage nft;
    MultisigPage multisig;
    CorporatePage corporate;

    send.setWalletModel(&model);
    receive.setWalletModel(&model);
    overview.setWalletModel(&model);
    mining.setWalletModel(&model);
    history.setWalletModel(&model);
    nft.setWalletModel(&model);
    multisig.setWalletModel(&model);
    corporate.setWalletModel(&model);

    QPushButton* sendButton = findButton(send, QStringLiteral("Send"));
    geocoin::test::expect(sendButton && !sendButton->isEnabled(), "Send stays disabled until a wallet exists");
    QLabel* sendNote = findLabelContaining(send, QStringLiteral("Load or create a wallet"));
    geocoin::test::expect(sendNote && !sendNote->isHidden(), "the send page explains that a wallet is required");
    QLineEdit* amountEdit = findLineEdit(send, QStringLiteral("0.00000000"));
    geocoin::test::expect(amountEdit != nullptr, "the amount field exists");
    amountEdit->setText(QStringLiteral("1"));
    geocoin::test::expect(findButton(send, QStringLiteral("Send"))->isEnabled() == false, "typing an amount does not enable Send");

    geocoin::test::expect(findLabelContaining(overview, QStringLiteral("No wallet is loaded")) != nullptr,
                          "the overview tells the user to load a wallet");
    QPushButton* overviewCopy = findButton(overview, QStringLiteral("Copy"));
    geocoin::test::expect(overviewCopy && !overviewCopy->isEnabled(), "overview copy waits for an address");

    QPushButton* receiveCopy = findButton(receive, QStringLiteral("Copy"));
    geocoin::test::expect(receiveCopy && !receiveCopy->isEnabled(), "receive copy waits for an address");
    geocoin::test::expect(findLineEdit(receive, QStringLiteral("No wallet loaded")) != nullptr,
                          "receive shows that no wallet is loaded");

    QPushButton* startMining = findButton(mining, QStringLiteral("Start Mining"));
    geocoin::test::expect(startMining && !startMining->isEnabled(), "mining stays off without a wallet");
    geocoin::test::expect(findLabelContaining(mining, QStringLiteral("No wallet loaded")) != nullptr,
                          "mining names the missing wallet");

    geocoin::test::expect(findLabelContaining(history, QStringLiteral("No transactions yet")) != nullptr,
                          "history starts empty");

    QPushButton* createDraft = findButton(multisig, QStringLiteral("Create draft"));
    geocoin::test::expect(createDraft && !createDraft->isEnabled(), "a multisig draft waits for a configuration");
    geocoin::test::expect(findLabelContaining(corporate, QStringLiteral("Corporate management")) != nullptr,
                          "the corporate page is present");
    QPushButton* founderDraft = findButton(corporate, QStringLiteral("Create draft"));
    geocoin::test::expect(founderDraft && !founderDraft->isEnabled(),
                          "a corporate draft waits for founders and directors");

    dialogs.clear();
    clickButton(nft, QStringLiteral("Create NFT / Cadastr"));
    geocoin::test::expect(dialogs.text().contains(QStringLiteral("load or create a wallet")),
                          "NFT creation asks for a wallet");

    QTemporaryDir directory;
    geocoin::test::expect(directory.isValid(), "wallet directory");
    model.setDataDirectory(directory.path());
    const QString password = QStringLiteral("gui-contract");
    geocoin::test::expect(model.createWallet(directory.filePath(QStringLiteral("contract-wallet.bin")), password), "create the wallet used by the pages");
    const QString address = model.getAddress();
    geocoin::test::expect(!address.isEmpty(), "created wallet has an address");
    checkNftImagePrompt(nft, model, dialogs);

    geocoin::test::expect(sendButton->isEnabled(), "Send enables after the wallet is created");
    QLabel* overviewHint = findLabelContaining(overview, QStringLiteral("No wallet is loaded"));
    geocoin::test::expect(overviewHint && overviewHint->isHidden(),
                          "the empty-wallet hint hides after creation");
    QLineEdit* overviewAddress = nullptr;
    for (QLineEdit* edit : overview.findChildren<QLineEdit*>()) {
        if (edit->text() == address) {
            overviewAddress = edit;
        }
    }
    geocoin::test::expect(overviewAddress != nullptr, "overview shows the wallet address");
    geocoin::test::expect(overviewCopy->isEnabled(), "overview copy enables with the address");

    QLineEdit* receiveAddress = nullptr;
    for (QLineEdit* edit : receive.findChildren<QLineEdit*>()) {
        if (edit->text() == address) {
            receiveAddress = edit;
        }
    }
    geocoin::test::expect(receiveAddress != nullptr, "receive shows the wallet address");
    geocoin::test::expect(receiveCopy->isEnabled(), "receive copy enables with the address");

    geocoin::test::expect(findLabelContaining(mining, address) != nullptr, "mining shows the wallet address");
    geocoin::test::expect(startMining->isEnabled(), "mining can start after the wallet is created");

    QLineEdit* payTo = findLineEdit(send, QStringLiteral("GEO"));
    QLineEdit* feeEdit = nullptr;
    for (QLineEdit* edit : send.findChildren<QLineEdit*>()) {
        if (edit != payTo && edit != amountEdit && !edit->text().isEmpty()) {
            feeEdit = edit;
        }
    }
    geocoin::test::expect(payTo && feeEdit, "send form has recipient and fee fields");
    qint64 shownFee = 0;
    geocoin::test::expect(GUIUtil::parseAmount(feeEdit->text(), shownFee) && shownFee >= WalletModel::standardRelayFee(nullptr),
                          "the suggested fee meets the relay minimum");

    dialogs.clear();
    payTo->setText(QStringLiteral("not-an-address"));
    amountEdit->setText(QStringLiteral("1"));
    clickButton(send, QStringLiteral("Send"));
    geocoin::test::expect(dialogs.text().contains(QStringLiteral("not a valid GeoCoin address")),
                          "Send rejects an invalid address");

    dialogs.clear();
    payTo->setText(address);
    feeEdit->setText(QStringLiteral("0.00000001"));
    clickButton(send, QStringLiteral("Send"));
    geocoin::test::expect(dialogs.text().contains(QStringLiteral("relay minimum")),
                          "Send rejects a fee below the relay minimum");

    dialogs.clear();
    amountEdit->setText(QStringLiteral("1"));
    feeEdit->setText(GUIUtil::formatAmount(WalletModel::standardRelayFee(nullptr)));
    clickButton(send, QStringLiteral("Send"));
    geocoin::test::expect(dialogs.text().contains(QStringLiteral("Insufficient balance")),
                          "Send rejects an amount the wallet cannot pay");

    model.beginQuiesce();
    QElapsedTimer closeTimeout;
    closeTimeout.start();
    while (!model.isQuiesced() && closeTimeout.elapsed() < 5000) {
        QCoreApplication::processEvents();
        QThread::msleep(1);
    }
    geocoin::test::expect(model.isQuiesced(), "wallet workers quiesce before closing the pages");
    model.closeWallet();
    geocoin::test::expect(!sendButton->isEnabled(), "closing the wallet disables Send");
    geocoin::test::expect(findLabelContaining(send, QStringLiteral("Load or create a wallet")) &&
                              !findLabelContaining(send, QStringLiteral("Load or create a wallet"))->isHidden(),
                          "the send page returns to the empty-wallet note");
    geocoin::test::expect(!startMining->isEnabled(), "closing the wallet disables mining");
}

QString buildSyntheticMultisigSpendDraft(const geocoin::Address& participantA,
                                         const geocoin::Address& participantB)
{
    const std::vector<geocoin::Address> participants{participantA, participantB};
    const auto multisig = geocoin::wallet::create_multisig_address(2, 2, participants);

    geocoin::core::Transaction tx;
    tx.version = 2;
    tx.witness_version = geocoin::consensus::params::WITNESS_FORMAT_VERSION_CURRENT;
    tx.type = geocoin::core::TransactionType::MULTISIG_SPEND;
    tx.timestamp = 1700000000;
    tx.m = 2;
    tx.n = 2;
    tx.spend_participants = participants;

    geocoin::core::TxInput input;
    input.prev_tx_hash[0] = 0x42;
    input.vout = 0;
    input.sequence = 0xFFFFFFFFu;
    tx.inputs.push_back(input);

    geocoin::core::TxOutput output;
    output.value = 100000;
    output.address = participantB;
    tx.outputs.push_back(output);

    QJsonObject draft;
    draft[QStringLiteral("type")] = QStringLiteral("multisig_spend");
    draft[QStringLiteral("multisig_address")] = QString::fromStdString(multisig.address);
    draft[QStringLiteral("spending_tx_hash")] = QString::fromStdString(
        geocoin::utils::hash256_to_hex(tx.get_hash_without_commitments()));
    draft[QStringLiteral("tx_hex")] = QString::fromStdString(
        geocoin::utils::bytes_to_hex(tx.serialize()));
    return QString::fromUtf8(QJsonDocument(draft).toJson(QJsonDocument::Compact));
}

void checkSignCommitmentNoModalAndCrosstalkAndCorporateSigner(DialogLog& dialogs)
{
    QTemporaryDir dir;
    geocoin::test::expect(dir.isValid(), "signer regression directory");

    WalletModel model;
    model.setDataDirectory(dir.path());
    const QString password = QStringLiteral("signer-secret-pass");
    const QString walletPath = dir.filePath(QStringLiteral("signer-wallet.bin"));
    geocoin::test::expect(model.createWallet(walletPath, password), "create encrypted wallet for signer regressions");

    const geocoin::Address participantA(model.getAddress().toStdString());
    geocoin::bytes secondKey(32, 0);
    secondKey.back() = 0x55;
    geocoin::Address participantB;
    geocoin::test::expect(geocoin::crypto::compute_address_from_private_key(secondKey, participantB),
                          "derive second participant address");
    const QString secondKeyHex = QString::fromStdString(geocoin::utils::bytes_to_hex(secondKey));
    const QString draftJson = buildSyntheticMultisigSpendDraft(participantA, participantB);

    // F-GUI-01: WalletModel::signCommitment must never block on a UI dialog.
    QString lastError;
    QString lastHash;
    int readyCount = 0;
    int failCount = 0;
    QObject::connect(&model, &WalletModel::multisigCommitmentReady,
                     [&](const QString&, const QString& hash, const QString&) {
        ++readyCount;
        lastHash = hash;
    });
    QObject::connect(&model, &WalletModel::multisigCommitmentFailed,
                     [&](const QString& error) {
        ++failCount;
        lastError = error;
    });

    model.signCommitment(draftJson, QStringLiteral("wallet"), model.getAddress(), false);
    geocoin::test::expect(failCount == 1 && readyCount == 0 && lastError.contains(QStringLiteral("password"), Qt::CaseInsensitive),
                          "F-GUI-01: signCommitment fails cleanly when wallet password is empty without opening a dialog");
    geocoin::test::expect(QApplication::activeModalWidget() == nullptr,
                          "F-GUI-01: signCommitment opened no modal widget");

    model.signCommitment(draftJson, QStringLiteral("wallet"), model.getAddress(), false, QStringLiteral("wrong-password"));
    geocoin::test::expect(failCount == 2 && readyCount == 0,
                          "F-GUI-01: signCommitment rejects wrong password");

    model.signCommitment(draftJson, QStringLiteral("wallet"), model.getAddress(), false, password);
    geocoin::test::expect(readyCount == 1 && !lastHash.isEmpty(),
                          "F-GUI-01: signCommitment succeeds when explicit wallet password is provided");

    // F-GUI-07 & F-GUI-08: crosstalk isolation between MultisigPage and CorporatePage,
    // plus CorporatePage signer key textChanged + walletStateChanged updates.
    MultisigPage multisig;
    CorporatePage corporate;
    multisig.setWalletModel(&model);
    corporate.setWalletModel(&model);

    // Unsolicited model signals when neither page initiated signing must be ignored.
    dialogs.clear();
    emit model.multisigCommitmentFailed(QStringLiteral("stray-failure"));
    emit model.multisigCommitmentReady(QStringLiteral("aa"), QStringLiteral("bb"), QString());
    geocoin::test::expect(dialogs.text().isEmpty(),
                          "F-GUI-07: idle MultisigPage and CorporatePage ignore unsolicited commitment signals");

    // Populate CorporatePage signer draft and verify F-GUI-08 key source updates.
    QTextEdit* corpSignerDraft = nullptr;
    for (QTextEdit* edit : corporate.findChildren<QTextEdit*>()) {
        if (edit->placeholderText().contains(QStringLiteral("JSON draft"))) {
            corpSignerDraft = edit;
            break;
        }
    }
    geocoin::test::expect(corpSignerDraft != nullptr, "CorporatePage signer draft edit exists");
    corpSignerDraft->setPlainText(draftJson);

    QPushButton* corpSignButton = findButton(corporate, QStringLiteral("Create and sign commitment"));
    geocoin::test::expect(corpSignButton != nullptr, "CorporatePage sign commitment button exists");
    geocoin::test::expect(corpSignButton->isEnabled(), "F-GUI-08: wallet key source enables CorporatePage sign button");

    QRadioButton* corpWalletRadio = nullptr;
    QRadioButton* corpFileRadio = nullptr;
    QRadioButton* corpManualRadio = nullptr;
    for (QRadioButton* radio : corporate.findChildren<QRadioButton*>()) {
        if (radio->text() == QStringLiteral("From wallet")) corpWalletRadio = radio;
        else if (radio->text() == QStringLiteral("From file")) corpFileRadio = radio;
        else if (radio->text() == QStringLiteral("Enter manually")) corpManualRadio = radio;
    }
    geocoin::test::expect(corpWalletRadio && corpFileRadio && corpManualRadio,
                          "CorporatePage signer key source radios exist");

    QLineEdit* corpFileEdit = findLineEdit(corporate, QStringLiteral("Path to file"));
    QLineEdit* corpManualEdit = findLineEdit(corporate, QStringLiteral("Enter private key"));
    geocoin::test::expect(corpFileEdit && corpManualEdit, "CorporatePage signer key fields exist");

    corpFileRadio->click();
    geocoin::test::expect(!corpSignButton->isEnabled(), "F-GUI-08: empty file path keeps CorporatePage sign button disabled");
    corpFileEdit->setText(QStringLiteral("/tmp/some-key.txt"));
    geocoin::test::expect(corpSignButton->isEnabled(), "F-GUI-08: typing file path enables CorporatePage sign button");
    corpFileEdit->clear();
    geocoin::test::expect(!corpSignButton->isEnabled(), "F-GUI-08: clearing file path disables CorporatePage sign button");

    corpManualRadio->click();
    geocoin::test::expect(!corpSignButton->isEnabled(), "F-GUI-08: empty manual key keeps CorporatePage sign button disabled");
    corpManualEdit->setText(QStringLiteral("short"));
    geocoin::test::expect(!corpSignButton->isEnabled(), "F-GUI-08: short manual key keeps CorporatePage sign button disabled");
    corpManualEdit->setText(secondKeyHex);
    geocoin::test::expect(corpSignButton->isEnabled(), "F-GUI-08: valid manual key enables CorporatePage sign button");

    // Disable broadcast on CorporatePage signer and click sign: only CorporatePage should show a dialog.
    for (QCheckBox* check : corporate.findChildren<QCheckBox*>()) {
        if (check->text().contains(QStringLiteral("Send commitment"))) {
            check->setChecked(false);
        }
    }
    dialogs.clear();
    corpSignButton->click();
    const QString corpLog = dialogs.text();
    geocoin::test::expect(corpLog.count(QStringLiteral("---")) == 1 &&
                          corpLog.contains(QStringLiteral("Commitment is ready")),
                          "F-GUI-07: CorporatePage commitment emits exactly one dialog without MultisigPage crosstalk");
    geocoin::test::expect(corpManualEdit->text().isEmpty() && !corpManualEdit->isUndoAvailable(),
                          "F-GUI-10: CorporatePage scrubs manual key field and undo history after signing");

    // Now trigger failure from MultisigPage signer and verify only MultisigPage responds (1 dialog, not 2).
    QTextEdit* multiSignerDraft = nullptr;
    for (QTextEdit* edit : multisig.findChildren<QTextEdit*>()) {
        if (edit->placeholderText().contains(QStringLiteral("GEOM"))) {
            multiSignerDraft = edit;
            break;
        }
    }
    geocoin::test::expect(multiSignerDraft != nullptr, "MultisigPage signer draft edit exists");
    multiSignerDraft->setPlainText(draftJson);
    QRadioButton* multiManualRadio = nullptr;
    for (QRadioButton* radio : multisig.findChildren<QRadioButton*>()) {
        if (radio->text().contains(QStringLiteral("Manually"))) {
            multiManualRadio = radio;
            break;
        }
    }
    QLineEdit* multiManualEdit = findLineEdit(multisig, QStringLiteral("a1b2c3d4"));
    QPushButton* multiSignButton = findButton(multisig, QStringLiteral("Create and sign commitment"));
    geocoin::test::expect(multiManualRadio && multiManualEdit && multiSignButton,
                          "MultisigPage signer manual key controls exist");
    multiManualRadio->click();
    multiManualEdit->setText(QString(64, QLatin1Char('z'))); // invalid hex -> commitment failure
    geocoin::test::expect(multiSignButton->isEnabled(), "MultisigPage sign button enables for 64-char manual input");

    dialogs.clear();
    multiSignButton->click();
    const QString multiLog = dialogs.text();
    geocoin::test::expect(multiLog.count(QStringLiteral("---")) == 1 &&
                          multiLog.contains(QStringLiteral("Could not create the commitment")),
                          "F-GUI-07: MultisigPage commitment failure emits exactly one dialog without CorporatePage crosstalk");
    geocoin::test::expect(multiManualEdit->text().isEmpty() && !multiManualEdit->isUndoAvailable(),
                          "F-GUI-10: MultisigPage scrubs manual key field and undo history after signing");

    // F-GUI-08: walletStateChanged toggles CorporatePage wallet key readiness on close/reload.
    corpWalletRadio->click();
    geocoin::test::expect(corpSignButton->isEnabled(), "F-GUI-08: CorporatePage wallet radio ready while wallet loaded");
    model.beginQuiesce();
    QElapsedTimer timeout;
    timeout.start();
    while (!model.isQuiesced() && timeout.elapsed() < 5000) {
        QCoreApplication::processEvents();
        QThread::msleep(1);
    }
    geocoin::test::expect(model.isQuiesced(), "quiesce signer test model");
    model.closeWallet();
    geocoin::test::expect(!corpSignButton->isEnabled(),
                          "F-GUI-08: closing wallet disables CorporatePage wallet key signing via walletStateChanged");
    geocoin::test::expect(model.loadWallet(walletPath, password), "reload wallet for walletStateChanged check");
    geocoin::test::expect(corpSignButton->isEnabled(),
                          "F-GUI-08: reloading wallet re-enables CorporatePage wallet key signing via walletStateChanged");

    // F-GUI-07: detaching wallet model resets commitmentInProgress cleanly.
    multisig.setWalletModel(nullptr);
    corporate.setWalletModel(nullptr);
}

void checkTransactionPageDetachAndSecretHygiene()
{
    // F-GUI-09: TransactionPage::setWalletModel(nullptr) must clear transactionTableModel
    // and never dereference a destroyed TransactionTableModel on subsequent calls.
    TransactionPage history;
    {
        auto transient = std::make_unique<WalletModel>();
        history.setWalletModel(transient.get());
        history.setWalletModel(nullptr);
        transient.reset();
        history.setWalletModel(nullptr);
    }
    {
        auto transient = std::make_unique<WalletModel>();
        history.setWalletModel(transient.get());
        transient.reset(); // QPointer auto-nulls even if model was destroyed before detach
        history.setWalletModel(nullptr);
    }
    WalletModel replacement;
    history.setWalletModel(&replacement);
    history.setWalletModel(nullptr);

    // F-GUI-10: cleanseQString must not allocate COW detach copies on shared strings
    // and must safely handle static literals and detached buffers.
    QString sharedA = QString::fromLatin1("shared-secret-token");
    QString sharedB = sharedA;
    const QChar* sharedPtr = sharedB.constData();
    GUIUtil::cleanseQString(sharedA);
    geocoin::test::expect(sharedA.isEmpty(), "F-GUI-10: cleanseQString clears shared reference");
    geocoin::test::expect(sharedB == QStringLiteral("shared-secret-token") && sharedB.constData() == sharedPtr,
                          "F-GUI-10: cleanseQString leaves other COW reference intact without detaching");
    geocoin::test::expect(sharedB.isDetached(), "F-GUI-10: remaining owner is now detached");
    GUIUtil::cleanseQString(sharedB);
    geocoin::test::expect(sharedB.isEmpty(), "F-GUI-10: cleanseQString wipes detached owner");

    QString literal = QStringLiteral("static-literal-secret");
    GUIUtil::cleanseQString(literal);
    geocoin::test::expect(literal.isEmpty(), "F-GUI-10: cleanseQString safely clears static QStringLiteral");

    // F-GUI-10: scrubLineEdit clears widget text, resets undo/redo history, and drops
    // all Qt COW references before cleansing the captured QString buffer.
    GUIUtil::scrubLineEdit(nullptr);
    {
        QLineEdit typedEdit;
        typedEdit.setEchoMode(QLineEdit::Password);
        typedEdit.insert(QString::fromLatin1("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"));
        geocoin::test::expect(typedEdit.isUndoAvailable(),
                              "F-GUI-10: interactive insert populates QLineEdit undo stack");
        GUIUtil::scrubLineEdit(&typedEdit);
        geocoin::test::expect(typedEdit.text().isEmpty() &&
                              !typedEdit.isUndoAvailable() &&
                              !typedEdit.isRedoAvailable(),
                              "F-GUI-10: scrubLineEdit empties QLineEdit and clears undo/redo stack");
        typedEdit.undo();
        geocoin::test::expect(typedEdit.text().isEmpty(),
                              "F-GUI-10: undo after scrubLineEdit cannot recover secret");

        // Even if the user already backspaced the secret (in Normal mode where Qt keeps
        // delete-undo active), scrubLineEdit must still clear the undo stack.
        QLineEdit normalEdit;
        normalEdit.setEchoMode(QLineEdit::Normal);
        normalEdit.insert(QString::fromLatin1("deleted-secret-still-in-undo"));
        normalEdit.selectAll();
        normalEdit.backspace();
        geocoin::test::expect(normalEdit.text().isEmpty() && normalEdit.isUndoAvailable(),
                              "F-GUI-10: backspaced secret remains recoverable via undo before scrub");
        GUIUtil::scrubLineEdit(&normalEdit);
        geocoin::test::expect(!normalEdit.isUndoAvailable() && !normalEdit.isRedoAvailable(),
                              "F-GUI-10: scrubLineEdit clears undo stack even when text is already empty");
        normalEdit.undo();
        geocoin::test::expect(normalEdit.text().isEmpty(),
                              "F-GUI-10: undo cannot recover previously backspaced secret after scrub");
    }
    for (const QLineEdit::EchoMode mode : {QLineEdit::Password, QLineEdit::Normal}) {
        QLineEdit sharedEdit;
        sharedEdit.setEchoMode(mode);
        sharedEdit.setText(QString::fromLatin1("widget-shared-secret-key-0123456789abcdef0123456789abcdef01234567"));
        QString liveHandle = sharedEdit.text();
        const QChar* widgetBufPtr = liveHandle.constData();
        geocoin::test::expect(!liveHandle.isDetached(),
                              "F-GUI-10: live QString shares QLineEdit internal buffer before scrub");
        GUIUtil::scrubLineEdit(&sharedEdit);
        geocoin::test::expect(sharedEdit.text().isEmpty() &&
                              !sharedEdit.isUndoAvailable() &&
                              !sharedEdit.isRedoAvailable(),
                              "F-GUI-10: scrubLineEdit leaves QLineEdit empty with no undo history");
        geocoin::test::expect(liveHandle.constData() == widgetBufPtr && liveHandle.isDetached(),
                              "F-GUI-10: scrubLineEdit drops all widget COW references so sole survivor is detached");
        GUIUtil::cleanseQString(liveHandle);
        geocoin::test::expect(liveHandle.isEmpty(),
                              "F-GUI-10: cleanseQString wipes detached former widget buffer");
    }

    // F-GUI-10: getStyledText returns a fresh detached copy on Accept and drops/scrubs
    // all QInputDialog and child QLineEdit COW references on both Accept and Reject.
    {
        QString returned = QString::fromLatin1("prior-caller-secret");
        QString liveHandle;
        const QChar* widgetBufPtr = nullptr;
        bool sawDialog = false;
        bool sawNulOverwrite = false;
        bool lastUndoAvailable = true;
        QString lastEditText = QStringLiteral("unset");
        const QString expectedSecret = QStringLiteral("styled-dialog-secret-accept");

        driveNextInputDialog([&](QInputDialog* dialog) {
            QLineEdit* edit = dialog->findChild<QLineEdit*>();
            geocoin::test::expect(edit != nullptr, "F-GUI-10: QInputDialog has child QLineEdit");
            edit->setText(QString::fromLatin1("styled-dialog-secret-accept"));
            liveHandle = edit->text();
            widgetBufPtr = liveHandle.constData();
            geocoin::test::expect(!liveHandle.isDetached(),
                                  "F-GUI-10: live handle shares dialog QLineEdit buffer before Accept");
            QObject::connect(edit, &QLineEdit::textChanged, dialog,
                             [edit, &sawNulOverwrite, &lastUndoAvailable, &lastEditText](const QString& value) {
                if (!value.isEmpty() && value == QString(value.size(), QChar(0))) {
                    sawNulOverwrite = true;
                }
                lastEditText = value;
                lastUndoAvailable = edit->isUndoAvailable();
            });
            sawDialog = true;
            dialog->accept();
        });

        const bool accepted = GUIUtil::getStyledText(
            nullptr, QStringLiteral("Secret"), QStringLiteral("Enter secret:"), returned, QLineEdit::Password);
        geocoin::test::expect(sawDialog && accepted, "F-GUI-10: getStyledText accepted test dialog");
        geocoin::test::expect(returned == expectedSecret && returned.isDetached(),
                              "F-GUI-10: getStyledText returns detached QString matching entered secret");
        geocoin::test::expect(returned.constData() != widgetBufPtr,
                              "F-GUI-10: getStyledText return value does not alias widget buffer");
        geocoin::test::expect(liveHandle.constData() == widgetBufPtr && liveHandle.isDetached(),
                              "F-GUI-10: getStyledText drops all dialog and QLineEdit COW refs on Accept");
        geocoin::test::expect(sawNulOverwrite && lastEditText.isEmpty() && !lastUndoAvailable,
                              "F-GUI-10: getStyledText overwrites and clears dialog QLineEdit on Accept");
        GUIUtil::cleanseQString(liveHandle);
        GUIUtil::cleanseQString(returned);
    }
    {
        QString typedResult;
        bool sawDialog = false;
        bool sawNulOverwrite = false;
        bool lastUndoAvailable = true;
        QString lastEditText = QStringLiteral("unset");

        driveNextInputDialog([&](QInputDialog* dialog) {
            QLineEdit* edit = dialog->findChild<QLineEdit*>();
            geocoin::test::expect(edit != nullptr, "F-GUI-10: QInputDialog has child QLineEdit for typed input");
            edit->insert(QString::fromLatin1("typed-dialog-secret-detached"));
            geocoin::test::expect(edit->isUndoAvailable(),
                                  "F-GUI-10: typed input creates dialog undo history before Accept");
            QObject::connect(edit, &QLineEdit::textChanged, dialog,
                             [edit, &sawNulOverwrite, &lastUndoAvailable, &lastEditText](const QString& value) {
                if (!value.isEmpty() && value == QString(value.size(), QChar(0))) {
                    sawNulOverwrite = true;
                }
                lastEditText = value;
                lastUndoAvailable = edit->isUndoAvailable();
            });
            sawDialog = true;
            dialog->accept();
        });

        const bool accepted = GUIUtil::getStyledText(
            nullptr, QStringLiteral("Secret"), QStringLiteral("Enter secret:"), typedResult, QLineEdit::Password);
        geocoin::test::expect(sawDialog && accepted &&
                              typedResult == QStringLiteral("typed-dialog-secret-detached") &&
                              typedResult.isDetached(),
                              "F-GUI-10: getStyledText returns exact detached secret without extra handles");
        geocoin::test::expect(sawNulOverwrite && lastEditText.isEmpty() && !lastUndoAvailable,
                              "F-GUI-10: getStyledText clears dialog QLineEdit and undo history on Accept");
        GUIUtil::cleanseQString(typedResult);
    }
    {
        QString cancelledOut = QStringLiteral("keep-existing");
        QString cancelLiveHandle;
        const QChar* cancelBufPtr = nullptr;
        bool sawDialog = false;
        bool sawNulOverwrite = false;
        bool lastUndoAvailable = true;
        QString lastEditText = QStringLiteral("unset");

        driveNextInputDialog([&](QInputDialog* dialog) {
            QLineEdit* edit = dialog->findChild<QLineEdit*>();
            geocoin::test::expect(edit != nullptr, "F-GUI-10: QInputDialog has child QLineEdit on Reject");
            edit->setText(QString::fromLatin1("typed-then-cancelled-secret"));
            cancelLiveHandle = edit->text();
            cancelBufPtr = cancelLiveHandle.constData();
            geocoin::test::expect(!cancelLiveHandle.isDetached(),
                                  "F-GUI-10: live handle shares dialog QLineEdit buffer before Reject");
            QObject::connect(edit, &QLineEdit::textChanged, dialog,
                             [edit, &sawNulOverwrite, &lastUndoAvailable, &lastEditText](const QString& value) {
                if (!value.isEmpty() && value == QString(value.size(), QChar(0))) {
                    sawNulOverwrite = true;
                }
                lastEditText = value;
                lastUndoAvailable = edit->isUndoAvailable();
            });
            sawDialog = true;
            dialog->reject();
        });

        const bool accepted = GUIUtil::getStyledText(
            nullptr, QStringLiteral("Secret"), QStringLiteral("Enter secret:"), cancelledOut, QLineEdit::Password);
        geocoin::test::expect(sawDialog && !accepted, "F-GUI-10: getStyledText returns false on Reject");
        geocoin::test::expect(cancelledOut == QStringLiteral("keep-existing"),
                              "F-GUI-10: getStyledText leaves caller output untouched on Reject");
        geocoin::test::expect(cancelLiveHandle.constData() == cancelBufPtr && cancelLiveHandle.isDetached(),
                              "F-GUI-10: getStyledText drops all dialog and QLineEdit COW refs on Reject");
        geocoin::test::expect(sawNulOverwrite && lastEditText.isEmpty() && !lastUndoAvailable,
                              "F-GUI-10: getStyledText overwrites and clears dialog QLineEdit on Reject");
        GUIUtil::cleanseQString(cancelLiveHandle);
    }

    QTemporaryDir keyDir;
    geocoin::test::expect(keyDir.isValid(), "key file temp dir");
#ifdef Q_OS_WIN
    {
        const QString path = keyDir.filePath(QStringLiteral("geocoin-gpu-rpc-test.pass"));
        const QByteArray password("synthetic-miner-password\n");
        geocoin::test::expect(GUIUtil::writeNewPrivateFile(path, password),
                              "GPU RPC file can be created in a normal Windows temp directory");
        geocoin::test::expect(!GUIUtil::writeNewPrivateFile(path, QByteArray("replacement\n")),
                              "GPU RPC file creation never overwrites an existing file");
        geocoin::test::expect(geocoin::utils::read_secret_file(path.toStdWString(), "RPC password") ==
                                  "synthetic-miner-password",
                              "GPU miner accepts the GUI-created RPC file");
        geocoin::test::expect(QFile::remove(path), "GPU RPC file can be removed after use");
    }
#endif

    // F-GUI-10: readPrivateKeyFileHex parses/validates on std::string before constructing QString.
    const QString keyPath = keyDir.filePath(QStringLiteral("test-key.txt"));
    const QString expectedHex = QString(64, QLatin1Char('a'));
    {
        const QByteArray content = QByteArray("Private Key:  ") + expectedHex.toLatin1() + QByteArray("  \n");
#ifdef Q_OS_WIN
        geocoin::test::expect(GUIUtil::writeNewPrivateFile(keyPath, content), "create private key fixture");
#else
        QFile keyFile(keyPath);
        geocoin::test::expect(keyFile.open(QIODevice::WriteOnly | QIODevice::Truncate), "open key file");
        keyFile.write(content);
        keyFile.close();
        geocoin::test::expect(QFile::setPermissions(keyPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner),
                              "restrict key file permissions");
#endif
    }
    QString parsedKey;
    QString keyError;
    geocoin::test::expect(GUIUtil::readPrivateKeyFileHex(keyPath, parsedKey, keyError) &&
                          parsedKey == expectedHex && parsedKey.isDetached(),
                          "F-GUI-10: readPrivateKeyFileHex trims labeled hex and returns detached QString");
    GUIUtil::cleanseQString(parsedKey);

    // F-GUI-10: WalletModel::exportPrivateKey returns exact detached 64-char lowercase hex.
    WalletModel exportModel;
    exportModel.setDataDirectory(keyDir.path());
    const QString exportPwd = QStringLiteral("export-secret-pass");
    geocoin::test::expect(exportModel.createWallet(keyDir.filePath(QStringLiteral("export.wallet")), exportPwd),
                          "create wallet for exportPrivateKey hygiene test");
    QString exportedHex = exportModel.exportPrivateKey(exportPwd);
    geocoin::test::expect(exportedHex.size() == 64 && exportedHex.isDetached(),
                          "F-GUI-10: exportPrivateKey returns detached 64-char hex QString");
    for (const QChar ch : exportedHex) {
        geocoin::test::expect((ch >= QLatin1Char('0') && ch <= QLatin1Char('9')) ||
                              (ch >= QLatin1Char('a') && ch <= QLatin1Char('f')),
                              "F-GUI-10: exportPrivateKey emits lowercase hex digits");
    }
    GUIUtil::cleanseQString(exportedHex);
}

} // namespace

int main(int argc, char** argv)
{
    QTemporaryDir settingsDir;
    if (!settingsDir.isValid()) return 1;
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDir.path());
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settingsDir.path());
    QCoreApplication::setOrganizationName(QStringLiteral("GeoCoinGuiContractTest"));
    QCoreApplication::setApplicationName(QStringLiteral("GeoCoinGuiContractTest"));
    QStandardPaths::setTestModeEnabled(true);
    QApplication application(argc, argv);
    QTemporaryDir dialogDirectory;
    geocoin::test::expect(dialogDirectory.isValid(), "dialog directory");
    const QString dialogPath = dialogDirectory.filePath(QStringLiteral("dialogs.log"));
    qputenv("GEOCOIN_GUI_TEST_AUTOCLOSE", dialogPath.toUtf8());
    DialogLog dialogs(dialogPath);

    try {
        checkAmountAndConfirmationRules();
        checkSpendableOutputsMatchTheWalletRule();
        checkRelayFees();
        checkPaymentConfirmation();
        checkCertificateNetwork();
        WalletModel model;
        checkPagesFollowTheWallet(model, dialogs);
        checkSignCommitmentNoModalAndCrosstalkAndCorporateSigner(dialogs);
        checkTransactionPageDetachAndSecretHygiene();
        std::cout << "GUI contract tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
