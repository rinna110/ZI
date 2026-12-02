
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
    auto processReceivedData = [chatDisplay, algorithmCombo]
    (const QByteArray& data) {

        QString selectedAlgorithm = algorithmCombo->currentText();

        if (selectedAlgorithm == "Bifid")
        {
            // Pretvaramo primljene bajtove u sifrovani tekst
            QString encrypted = QString::fromLatin1(data);

            // Desifrujemo poruku
            QString decrypted = decryptBifid(encrypted);

            // Vracamo slova u originalne bajtove
            QByteArray decodedBytes;
            bool success = decodeLettersToBytes(decrypted, decodedBytes);

            if (!success)
            {
                chatDisplay->append(
                    "Greska: Desifrovanje nije uspelo.");
                return;
            }

            // Pretvaramo bajtove nazad u originalni tekst
            QString originalMessage = QString::fromUtf8(decodedBytes);

            chatDisplay->append(
                "Primljena sifrovana poruka: " + encrypted);

            chatDisplay->append(
                "Desifrovana poruka: " +
                (originalMessage.isEmpty()
                    ? "[prazna poruka]"
                    : originalMessage));
        }
        else
        {
            chatDisplay->append(
                "Primljeni podaci: RC6-OFB obrada nije implementirana.");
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

    auto sendMessage = [this, messageInput, chatDisplay, algorithmCombo]() {

        QString message = messageInput->text();
        QByteArray originalBytes = message.toUtf8();

        QString selectedAlgorithm = algorithmCombo->currentText();

        if (selectedAlgorithm == "Bifid")
        {
            // Pretvaramo bajtove u slova Bifid alfabeta
            QString encodedLetters = encodeBytesToLetters(originalBytes);

            // Sifrujemo poruku
            QString encrypted = encryptBifid(encodedLetters);

            // Pretvaramo sifrovani tekst u bajtove za slanje
            QByteArray encryptedBytes = encrypted.toLatin1();

            // Pokusavamo slanje preko klijentske konekcije
            bool sent = tcpClient.sendData(encryptedBytes);

            // Ako nismo klijent, pokusavamo slanje preko servera
            if (!sent)
                sent = tcpServer.sendData(encryptedBytes);

            if (!sent)
            {
                chatDisplay->append(
                    "Greska: Nema aktivne TCP konekcije.");
                return;
            }

            chatDisplay->append(
                "Poslata poruka: " +
                (message.isEmpty() ? "[prazna poruka]" : message));

            chatDisplay->append("Sifrovano (Bifid): " + encrypted);

            messageInput->clear();
        }
        else if (selectedAlgorithm == "RC6 - OFB")
        {
            chatDisplay->append("RC6-OFB jos nije implementiran.");
        }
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
    mainLayout->addLayout(connectionLayout);
    mainLayout->addWidget(status);
    mainLayout->addWidget(chatDisplay);
    mainLayout->addLayout(messageLayout);

    setCentralWidget(centralWidget);
}
