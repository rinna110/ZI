
#include "mainwindow.h"

#include <QWidget>
#include <QLabel>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QPushButton>
#include <QLineEdit>
#include <QTextEdit>
#include <QComboBox>
#include <QIntValidator>
#include <QTcpSocket>
#include <QRegularExpression>

#include "../algorithms/rc6.h"
#include "../algorithms/bifid.h"

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent),
    tcpServer(),
    tcpClient()
{
    setWindowTitle("Secure Messenger");
    resize(900, 600);

    QWidget* centralWidget = new QWidget(this);
    QVBoxLayout* mainLayout = new QVBoxLayout(centralWidget);

    // Naslov aplikacije
    QLabel* title = new QLabel("Secure Messenger");

    QLabel* algorithmLabel = new QLabel("Algoritam za sifrovanje:");

    QComboBox* algorithmCombo = new QComboBox();

    algorithmCombo->addItem("Bifid");
    algorithmCombo->addItem("RC6 - OFB");

    // Unos RC6 kljuca
    QLineEdit* keyInput = new QLineEdit();
    keyInput->setPlaceholderText("RC6 kljuc (32 heksadecimalna karaktera)");

    keyInput->setEchoMode(QLineEdit::Password);

    keyInput->setVisible(false);

    connect(algorithmCombo, &QComboBox::currentTextChanged, this,
        [keyInput](const QString& algorithm) {
            keyInput->setVisible(algorithm == "RC6 - OFB");
        });

    // Provera i generisanje RC6 kljuca
    auto getRc6Key = [keyInput](Rc6Key& rc6Key) {

        QString keyText = keyInput->text().trimmed();

        QRegularExpression regex("^[0-9A-Fa-f]{32}$");

        if (!regex.match(keyText).hasMatch())
            return false;

        QByteArray keyBytes = QByteArray::fromHex(
            keyText.toLatin1());

        return generateRc6Key(keyBytes, rc6Key);
        };

    // Podaci za povezivanje
    QLineEdit* ipInput = new QLineEdit();
    ipInput->setPlaceholderText("IP adresa");

    QLineEdit* portInput = new QLineEdit();
    portInput->setPlaceholderText("Port");
    portInput->setValidator(new QIntValidator(1, 65535, portInput));

    QLineEdit* localPortInput = new QLineEdit();
    localPortInput->setPlaceholderText("Lokalni port");
    localPortInput->setValidator(
        new QIntValidator(1, 65535, localPortInput));

    QPushButton* startServerButton = new QPushButton("Pokreni server");
    QPushButton* connectButton = new QPushButton("Povezi se");
    QPushButton* disconnectButton = new QPushButton("Prekini vezu");

    QHBoxLayout* connectionLayout = new QHBoxLayout();

    connectionLayout->addWidget(ipInput);
    connectionLayout->addWidget(portInput);
    connectionLayout->addWidget(localPortInput);
    connectionLayout->addWidget(startServerButton);
    connectionLayout->addWidget(connectButton);
    connectionLayout->addWidget(disconnectButton);

    // Status konekcije
    QLabel* status = new QLabel("Status: Niste povezani");

    // Prostor za prikaz poruka
    QTextEdit* chatDisplay = new QTextEdit();
    chatDisplay->setReadOnly(true);

    // Pokretanje lokalnog TCP servera
    connect(startServerButton, &QPushButton::clicked, this,
        [this, localPortInput, status]() {
            bool ok = false;
            quint16 localPort = localPortInput->text().toUShort(&ok);

            if (!ok || localPort == 0)
            {
                status->setText("Unesite ispravan lokalni port.");
                return;
            }

            if (tcpServer.startServer(localPort))
            {
                status->setText(
                    "Server aktivan na portu: " +
                    QString::number(localPort));
            }
            else
            {
                status->setText(
                    "Server nije pokrenut. Proverite da li je port zauzet.");
            }
        });

    // Povezivanje sa drugom aplikacijom
    connect(connectButton, &QPushButton::clicked, this,
        [this, ipInput, portInput, status]() {
            bool ok = false;
            quint16 remotePort = portInput->text().toUShort(&ok);

            if (ipInput->text().isEmpty() || !ok || remotePort == 0)
            {
                status->setText("Unesite ispravnu IP adresu i port.");
                return;
            }

            status->setText("Povezivanje u toku...");

            tcpClient.connectToHost(ipInput->text(), remotePort);
        });

    // Prekidanje konekcije
    connect(disconnectButton, &QPushButton::clicked, this,
        [this, status]() {
            tcpClient.disconnectFromHost();
            tcpServer.stopServer();

            status->setText("Veza je prekinuta.");
        });

    // Obavestenje o uspesnom povezivanju
    connect(&tcpClient, &TcpClient::connected, this,
        [status]() {
            status->setText("Povezani ste sa drugom aplikacijom.");
        });

    // Obavestenje o prekidu klijentske konekcije
    connect(&tcpClient, &TcpClient::disconnected, this,
        [status]() {
            status->setText("Klijentska veza je prekinuta.");
        });

    // Prikaz mreznih gresaka
    connect(&tcpClient, &TcpClient::errorOccurred, this,
        [chatDisplay, status](const QString& error) {
            chatDisplay->append("Mrezna greska: " + error);
            status->setText("Doslo je do mrezne greske.");
        });

    // Obavestenje kada se druga aplikacija poveze na nas server
    connect(&tcpServer, &TcpServer::clientConnected, this,
        [status](QTcpSocket*) {
            status->setText(
                "Druga aplikacija se povezala na nas server.");
        });

    // Obavestenje kada se klijent odvoji od naseg servera
    connect(&tcpServer, &TcpServer::clientDisconnected, this,
        [status]() {
            status->setText("Klijent se odvojio od servera.");
        });

    // Obrada primljene sifrovane poruke
    auto processReceivedData = [chatDisplay, getRc6Key]
    (const QByteArray& data) {

        if (data.isEmpty())
        {
            chatDisplay->append("Greska: Primljen je prazan paket.");
            return;
        }

        // Prvi bajt odredjuje algoritam
        quint8 algorithmId = static_cast<quint8>(static_cast<unsigned char>(data.at(0)));

        // Ostatak paketa sadrzi sifrovane podatke
        QByteArray payload = data.mid(1);

        // BIFID
        if (algorithmId == 1)
        {
            QString encrypted = QString::fromLatin1(payload);

            QString decrypted = decryptBifid(encrypted);

            QByteArray decodedBytes;

            bool success = decodeLettersToBytes(decrypted, decodedBytes);

            if (!success)
            {
                chatDisplay->append("Greska: Bifid desifrovanje nije uspelo.");
                return;
            }

            QString originalMessage = QString::fromUtf8(decodedBytes);

            chatDisplay->append("Primljena sifrovana poruka (Bifid): " + encrypted);

            chatDisplay->append("Desifrovana poruka: " +(originalMessage.isEmpty() ? "[prazna poruka]": originalMessage));
        }

        // RC6 - OFB
        else if (algorithmId == 2)
        {
            // Paket mora da sadrzi oznaku algoritma i IV
            if (payload.size() < 16)
            {
                chatDisplay->append("Greska: RC6-OFB paket je neispravan.");
                return;
            }

            Rc6Key rc6Key;

            if (!getRc6Key(rc6Key))
            {
                chatDisplay->append("Greska: Unesite ispravan RC6 kljuc.");
                return;
            }

            // Prvih 16 bajtova predstavljaju IV
            QByteArray iv = payload.left(16);

            // Ostatak predstavljaju sifrovani podaci
            QByteArray encryptedBytes = payload.mid(16);

            QByteArray decryptedBytes;

            bool success = processRc6OFB(encryptedBytes,rc6Key,iv,decryptedBytes);

            if (!success)
            {
                chatDisplay->append("Greska: RC6-OFB desifrovanje nije uspelo.");
                return;
            }

            QString originalMessage = QString::fromUtf8(decryptedBytes);

            chatDisplay->append("Primljena RC6-OFB poruka: " +encryptedBytes.toHex());

            chatDisplay->append("Desifrovana poruka: "+ (originalMessage.isEmpty() ? "[prazna poruka]": originalMessage));
        }

        else
        {
            chatDisplay->append("Greska: Nepoznat algoritam.");
        }
        };

    // Obrada podataka primljenih preko servera
    connect(&tcpServer, &TcpServer::dataReceived, this,
        [processReceivedData](const QByteArray& data) {
            processReceivedData(data);
        });

    // Obrada podataka primljenih preko klijenta
    connect(&tcpClient, &TcpClient::dataReceived, this,
        [processReceivedData](const QByteArray& data) {
            processReceivedData(data);
        });

    // Unos poruke
    QLineEdit* messageInput = new QLineEdit();
    messageInput->setPlaceholderText("Unesite poruku...");

    QPushButton* sendButton = new QPushButton("Posalji");

    auto sendMessage = [this, messageInput, chatDisplay, algorithmCombo, getRc6Key]() {

        QString message = messageInput->text();

        QByteArray originalBytes = message.toUtf8();

        QString selectedAlgorithm =
            algorithmCombo->currentText();

        QByteArray packet;

        // BIFID
        if (selectedAlgorithm == "Bifid")
        {
            QString encodedLetters =
                encodeBytesToLetters(originalBytes);

            QString encrypted =
                encryptBifid(encodedLetters);

            QByteArray encryptedBytes =
                encrypted.toLatin1();

            // Oznaka 1 oznacava Bifid
            packet.append(char(1));
            packet.append(encryptedBytes);

            chatDisplay->append(
                "Sifrovano (Bifid): " + encrypted);
        }

        // RC6 - OFB
        else if (selectedAlgorithm == "RC6 - OFB")
        {
            Rc6Key rc6Key;

            if (!getRc6Key(rc6Key))
            {
                chatDisplay->append(
                    "Greska: Unesite kljuc od 32 heksadecimalna karaktera.");
                return;
            }

            // Generisanje novog IV-a
            QByteArray iv;
            generateRc6IV(iv);

            QByteArray encryptedBytes;

            bool success = processRc6OFB(
                originalBytes,
                rc6Key,
                iv,
                encryptedBytes);

            if (!success)
            {
                chatDisplay->append(
                    "Greska: RC6-OFB sifrovanje nije uspelo.");
                return;
            }

            // Oznaka 2 oznacava RC6-OFB
            packet.append(char(2));

            // Dodajemo IV
            packet.append(iv);

            // Dodajemo sifrovane podatke
            packet.append(encryptedBytes);

            chatDisplay->append(
                "Sifrovano (RC6-OFB): " +
                encryptedBytes.toHex());

            chatDisplay->append(
                "IV: " + iv.toHex());
        }

        // Slanje preko aktivne TCP konekcije
        bool sent = tcpClient.sendData(packet);

        if (!sent)
            sent = tcpServer.sendData(packet);

        if (!sent)
        {
            chatDisplay->append(
                "Greska: Nema aktivne TCP konekcije.");
            return;
        }

        chatDisplay->append(
            "Poslata poruka: " +
            (message.isEmpty()
                ? "[prazna poruka]"
                : message));

        messageInput->clear();
        };

    connect(sendButton, &QPushButton::clicked, this, sendMessage);

    connect(messageInput, &QLineEdit::returnPressed, this, sendMessage);

    QHBoxLayout* messageLayout = new QHBoxLayout();

    messageLayout->addWidget(messageInput);
    messageLayout->addWidget(sendButton);

    // Dodavanje elemenata u glavni raspored
    mainLayout->addWidget(title);
    mainLayout->addWidget(algorithmLabel);
    mainLayout->addWidget(algorithmCombo);
    mainLayout->addWidget(keyInput);
    mainLayout->addLayout(connectionLayout);
    mainLayout->addWidget(status);
    mainLayout->addWidget(chatDisplay);
    mainLayout->addLayout(messageLayout);

    setCentralWidget(centralWidget);
}
