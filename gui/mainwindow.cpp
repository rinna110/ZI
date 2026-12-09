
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
#include <QFileDialog>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryFile>
#include <QTimer>
#include <QJsonDocument>
#include <QJsonObject>
#include <QDateTime>
#include <QJsonParseError>
#include <QMessageBox>
#include <memory>

#include "../algorithms/rc6.h"
#include "../algorithms/bifid.h"
#include "../algorithms/sha1.h"
#include "../files/filetransfer.h"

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

        QByteArray keyBytes = QByteArray::fromHex(keyText.toLatin1());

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

    // Stanje prijema fajla
    struct IncomingFileState
    {
        QTemporaryFile* temporaryFile = nullptr;

        QString originalFileName;

        qint64 expectedEncryptedSize = 0;
        qint64 receivedEncryptedSize = 0;

        FileEncryptionAlgorithm algorithm =
            FileEncryptionAlgorithm::Bifid;

        QByteArray iv;
        QByteArray sha1Hash;
    };

    auto incomingFile = std::make_shared<IncomingFileState>();

    // Obrada primljene sifrovane poruke
    auto processReceivedData = [this,chatDisplay, getRc6Key,incomingFile]
    (const QByteArray& data) {


        if (data.isEmpty())
            return;

        quint8 packetType =
            static_cast<quint8>(
                static_cast<unsigned char>(data.at(0))
                );


        // PAKET 0xF0 - POCETAK PRENOSA FAJLA

        if (packetType == 0xF0)
        {
            // Prekid eventualnog prethodnog nezavrsenog prijema
            if (incomingFile->temporaryFile)
            {
                incomingFile->temporaryFile->deleteLater();
                incomingFile->temporaryFile = nullptr;
            }

            QJsonParseError parseError;

            QJsonDocument document =
                QJsonDocument::fromJson(data.mid(1), &parseError);

            if (parseError.error != QJsonParseError::NoError ||
                !document.isObject())
            {
                chatDisplay->append(
                    "Greska: Neispravni JSON metapodaci fajla."
                );
                return;
            }

            QJsonObject metadata = document.object();

            QString fileName =
                metadata["originalFileName"].toString();

            QString algorithmName =
                metadata["algorithm"].toString();

            qint64 encryptedSize =
                static_cast<qint64>(
                    metadata["encryptedSize"].toDouble(-1)
                    );

            QByteArray iv =
                QByteArray::fromHex(
                    metadata["iv"].toString().toLatin1()
                );

            QByteArray hash =
                QByteArray::fromHex(
                    metadata["sha1"].toString().toLatin1()
                );

            // Provera obaveznih metapodataka
            if (fileName.isEmpty() ||
                encryptedSize < 0 ||
                hash.size() != 20)
            {
                chatDisplay->append(
                    "Greska: Nedostaju ili nisu ispravni metapodaci."
                );
                return;
            }

            // Odredjivanje algoritma
            FileEncryptionAlgorithm algorithm;

            if (algorithmName == "Bifid")
            {
                algorithm = FileEncryptionAlgorithm::Bifid;

                if (!iv.isEmpty())
                {
                    chatDisplay->append(
                        "Greska: Neispravan Bifid IV."
                    );
                    return;
                }
            }
            else if (algorithmName == "RC6-OFB")
            {
                algorithm = FileEncryptionAlgorithm::Rc6OFB;

                if (iv.size() != 16)
                {
                    chatDisplay->append(
                        "Greska: Neispravan RC6-OFB IV."
                    );
                    return;
                }
            }
            else
            {
                chatDisplay->append(
                    "Greska: Nepoznat algoritam fajla."
                );
                return;
            }

            // Kreiranje privremenog fajla
            QTemporaryFile* tempFile = new QTemporaryFile(this);

            if (!tempFile->open())
            {
                chatDisplay->append(
                    "Greska: Nije moguce kreirati privremeni fajl."
                );

                tempFile->deleteLater();
                return;
            }

            // Cuvanje podataka o prijemu
            incomingFile->temporaryFile = tempFile;
            incomingFile->originalFileName =
                QFileInfo(fileName).fileName();

            incomingFile->expectedEncryptedSize =
                encryptedSize;

            incomingFile->receivedEncryptedSize = 0;
            incomingFile->algorithm = algorithm;
            incomingFile->iv = iv;
            incomingFile->sha1Hash = hash;

            chatDisplay->append(
                "Prijem fajla zapocet: " +
                incomingFile->originalFileName
            );

            chatDisplay->append(
                "Algoritam: " + algorithmName
            );

            return;
        }
        // PAKET 0xF1 - DEO FAJLA

        if (packetType == 0xF1)
        {
            if (!incomingFile->temporaryFile)
            {
                chatDisplay->append(
                    "Greska: Primljen je deo fajla bez pocetka prenosa."
                );
                return;
            }

            QByteArray chunk = data.mid(1);

            // Ne dozvoljavamo da primimo vise bajtova
            // nego sto je navedeno u metapodacima
            if (chunk.size() >
                incomingFile->expectedEncryptedSize -
                incomingFile->receivedEncryptedSize)
            {
                chatDisplay->append(
                    "Greska: Primljena kolicina podataka je prevelika."
                );

                incomingFile->temporaryFile->deleteLater();
                incomingFile->temporaryFile = nullptr;
                return;
            }

            qint64 written =
                incomingFile->temporaryFile->write(chunk);

            if (written != chunk.size())
            {
                chatDisplay->append(
                    "Greska pri upisivanju primljenog dela fajla."
                );

                incomingFile->temporaryFile->deleteLater();
                incomingFile->temporaryFile = nullptr;
                return;
            }

            incomingFile->receivedEncryptedSize += written;

            return;
        }

        // PAKET 0xF2 - KRAJ PRENOSA FAJLA

        if (packetType == 0xF2)
        {
            if (!incomingFile->temporaryFile)
            {
                chatDisplay->append(
                    "Greska: Primljen je zavrsetak nepoznatog prenosa."
                );
                return;
            }

            // Provera ukupne primljene velicine
            if (incomingFile->receivedEncryptedSize !=
                incomingFile->expectedEncryptedSize)
            {
                chatDisplay->append(
                    "Greska: Primljena velicina fajla se ne poklapa."
                );

                incomingFile->temporaryFile->deleteLater();
                incomingFile->temporaryFile = nullptr;
                return;
            }

            incomingFile->temporaryFile->flush();

            QString encryptedPath =
                incomingFile->temporaryFile->fileName();

            incomingFile->temporaryFile->close();

            // Izbor lokacije za cuvanje
            QString destinationPath =
                QFileDialog::getSaveFileName(
                    this,
                    "Sacuvajte primljeni fajl",
                    incomingFile->originalFileName
                );

            if (destinationPath.isEmpty())
            {
                chatDisplay->append(
                    "Cuvanje primljenog fajla je otkazano."
                );

                incomingFile->temporaryFile->deleteLater();
                incomingFile->temporaryFile = nullptr;
                return;
            }

            // RC6 kljuc je potreban za RC6-OFB
            Rc6Key rc6Key;
            const Rc6Key* keyPointer = nullptr;

            if (incomingFile->algorithm ==
                FileEncryptionAlgorithm::Rc6OFB)
            {
                if (!getRc6Key(rc6Key))
                {
                    chatDisplay->append(
                        "Greska: Unesite ispravan RC6 kljuc."
                    );

                    incomingFile->temporaryFile->deleteLater();
                    incomingFile->temporaryFile = nullptr;
                    return;
                }

                keyPointer = &rc6Key;
            }

            // Provera SHA1 integriteta i desifrovanje
            FileTransferResult result;

            bool success = decryptFile(
                encryptedPath,
                destinationPath,
                incomingFile->algorithm,
                keyPointer,
                incomingFile->iv,
                incomingFile->sha1Hash,
                result
            );

            if (success)
            {
                chatDisplay->append(
                    "SHA1 provera integriteta: USPESNA"
                );

                chatDisplay->append(
                    "Fajl je uspesno primljen i desifrovan: " +
                    destinationPath
                );
            }
            else
            {
                chatDisplay->append(
                    "Greska pri proveri integriteta ili desifrovanju: " +
                    result.errorMessage
                );
            }

            incomingFile->temporaryFile->deleteLater();
            incomingFile->temporaryFile = nullptr;

            return;
        }

        // POSTOJECI DEO ZA TEKSTUALNE PORUKE

        //paket sadrzi
        //1 bajt oznake algoritma + 20 bajtova SHA1 hash-a
        if (data.size() < 21)
        {
            chatDisplay->append("Primljen je neispravan paket.");
            return;
        }

        //prvi bajt oznacava algoritam
        quint8 algorithmId = static_cast<quint8>(static_cast<unsigned char>(data.at(0)));

        //sledecih 20 bajtova je SHA1 hash
        QByteArray receivedHash = data.mid(1, 20);

        // ostatak paketa je sifrovani sadrzaj
        QByteArray encryptedData = data.mid(21);

        QByteArray computedHash = computeSha1(encryptedData);

        //provera integriteta
        if (computedHash != receivedHash)
        {
            chatDisplay->append("Greska: Integritet poruke nije validan (SHA1 hash se ne poklapa).");
            return;
        }

        chatDisplay->append("SHA1 provera: USPESNA");
        
        //BIFID
        if (algorithmId == 1)
        {
			QString encryptedLetters = QString::fromLatin1(encryptedData);
			QString decryptedLetters = decryptBifid(encryptedLetters);
			QByteArray decryptedBytes;
			if (!decodeLettersToBytes(decryptedLetters, decryptedBytes))
			{
				chatDisplay->append("Greska: Bifid dekriptovanje nije uspelo.");
				return;
			}
			QString message = QString::fromUtf8(decryptedBytes);
			chatDisplay->append("Primljena poruka (Bifid): " + encryptedLetters);

			chatDisplay->append("Desifrovana poruka (Bifid): " + message);
        }
		//RC6 - OFB
		else if (algorithmId == 2)
		{   
			//mora da sadrzi barem 16 bajtova IV-a + sifrovane podatke
			if (encryptedData.size() < 16)
			{
				chatDisplay->append("Greska: Primljen paket je neispravan za RC6-OFB.");
				return;
			}
			//prvih 16 bajtova je IV, ostatak su sifrovani podaci
			QByteArray iv = encryptedData.left(16);
			QByteArray actualEncryptedData = encryptedData.mid(16);
			Rc6Key rc6Key;
			if (!getRc6Key(rc6Key))
			{
				chatDisplay->append("Greska: Unesite kljuc od 32 heksadecimalna karaktera.");
				return;
			}
			QByteArray decryptedBytes;
			bool success = processRc6OFB(actualEncryptedData, rc6Key, iv, decryptedBytes);
			if (!success)
			{
				chatDisplay->append("Greska: RC6-OFB dekriptovanje nije uspelo.");
				return;
			}
			QString message = QString::fromUtf8(decryptedBytes);
			chatDisplay->append("Primljena poruka (RC6-OFB): " + actualEncryptedData.toHex());
			chatDisplay->append("Desifrovana poruka (RC6-OFB): " + message);
		}
        else
        {
            chatDisplay->append("Greska: Nepoznat algoritam za dekriptovanje.");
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
    QPushButton* sendFileButton = new QPushButton("Izaberi i posalji fajl");

    auto sendMessage = [this, messageInput, chatDisplay, algorithmCombo, getRc6Key]() {

        QString message = messageInput->text();

        QByteArray originalBytes = message.toUtf8();

        QString selectedAlgorithm = algorithmCombo->currentText();

        //sifrovan sadrzaj
        QByteArray encryptedPayload;

        // BIFID
        if (selectedAlgorithm == "Bifid")
        {
            QString encodedLetters = encodeBytesToLetters(originalBytes);

            QString encrypted = encryptBifid(encodedLetters);

            QByteArray encryptedBytes = encrypted.toLatin1();

            encryptedPayload = encryptedBytes;

            chatDisplay->append("Sifrovano (Bifid): " + encrypted);
        }

        // RC6 - OFB
        else if (selectedAlgorithm == "RC6 - OFB")
        {
            Rc6Key rc6Key;

            if (!getRc6Key(rc6Key))
            {
                chatDisplay->append("Greska: Unesite kljuc od 32 heksadecimalna karaktera.");
                return;
            }

            // Generisanje novog IV-a
            QByteArray iv;
            generateRc6IV(iv);

            QByteArray encryptedBytes;

            bool success = processRc6OFB(originalBytes,rc6Key,iv,encryptedBytes);

            if (!success)
            {
                chatDisplay->append("Greska: RC6-OFB sifrovanje nije uspelo.");
                return;
            }

			//payload sadrzi IV + sifrovane podatke
			encryptedPayload = iv + encryptedBytes;

            chatDisplay->append("Sifrovano (RC6-OFB): " + encryptedBytes.toHex());

            chatDisplay->append("IV: " + iv.toHex());
        }
        else
		{
			chatDisplay->append("Greska: Nepoznat algoritam za sifrovanje.");
			return;
		}

		//racunanje SHA1 hasha sifrovanog sadrzaja
		QByteArray sha1Hash = computeSha1(encryptedPayload);

		chatDisplay->append("SHA1 hash sifrovanog sadrzaja: " + sha1Hash.toHex());

		//formiranje paketa: 1 bajt oznake algoritma + 20 bajtova SHA1 hash-a + sifrovani sadrzaj
        QByteArray packet;

        // Oznaka algoritma
        if (selectedAlgorithm == "Bifid")
            packet.append(char(1));
        else
            packet.append(char(2));

        // Dodavanje SHA-1 hash-a
        packet.append(sha1Hash);

        // Dodavanje sifrovanog sadrzaja
        packet.append(encryptedPayload);

        // Slanje preko aktivne TCP konekcije
        bool sent = tcpClient.sendData(packet);

        if (!sent)
            sent = tcpServer.sendData(packet);

        if (!sent)
        {
            chatDisplay->append("Greska: Nema aktivne TCP konekcije.");
            return;
        }

        chatDisplay->append("Poslata poruka: " + (message.isEmpty() ? "[prazna poruka]" : message));

        messageInput->clear();
        };

    connect(sendButton, &QPushButton::clicked, this, sendMessage);

    connect(messageInput, &QLineEdit::returnPressed, this, sendMessage);

    // Slanje fajla preko TCP konekcije
        connect(sendFileButton, &QPushButton::clicked, this,
            [this, sendFileButton, chatDisplay, status,
            algorithmCombo, getRc6Key]()
            {
                // Provera da li postoji aktivna TCP konekcija
                auto sendPacket = [this](const QByteArray& packet)
                    {
                        if (tcpClient.sendData(packet))
                            return true;

                        if (tcpServer.sendData(packet))
                            return true;

                        return false;
                    };

                // Izbor fajla
                QString sourcePath = QFileDialog::getOpenFileName(
                    this,
                    "Izaberite fajl za slanje"
                );

                if (sourcePath.isEmpty())
                    return;

                QFileInfo fileInfo(sourcePath);

                // Izbor algoritma
                FileEncryptionAlgorithm algorithm;
                Rc6Key rc6Key;
                const Rc6Key* keyPointer = nullptr;

                QString algorithmName;

                if (algorithmCombo->currentText() == "Bifid")
                {
                    algorithm = FileEncryptionAlgorithm::Bifid;
                    algorithmName = "Bifid";
                }
                else if (algorithmCombo->currentText() == "RC6 - OFB")
                {
                    if (!getRc6Key(rc6Key))
                    {
                        chatDisplay->append(
                            "Greska: Unesite ispravan RC6 kljuc."
                        );
                        return;
                    }

                    algorithm = FileEncryptionAlgorithm::Rc6OFB;
                    algorithmName = "RC6-OFB";
                    keyPointer = &rc6Key;
                }
                else
                {
                    chatDisplay->append("Nepoznat algoritam.");
                    return;
                }

                // Kreiranje privremenog fajla za sifrovani sadrzaj
                QTemporaryFile* encryptedTemp = new QTemporaryFile(this);

                if (!encryptedTemp->open())
                {
                    chatDisplay->append(
                        "Greska: Nije moguce kreirati privremeni fajl."
                    );

                    encryptedTemp->deleteLater();
                    return;
                }

                QString encryptedPath = encryptedTemp->fileName();

                encryptedTemp->close();

                // Sifrovanje fajla
                FileTransferResult result;

                bool encrypted = encryptFile(
                    sourcePath,
                    encryptedPath,
                    algorithm,
                    keyPointer,
                    result
                );

                if (!encrypted)
                {
                    chatDisplay->append(
                        "Greska pri sifrovanju fajla: " + result.errorMessage
                    );

                    encryptedTemp->deleteLater();
                    return;
                }

                // Otvaranje sifrovanog fajla za citanje
                QFile* encryptedReader = new QFile(encryptedPath, this);

                if (!encryptedReader->open(QIODevice::ReadOnly))
                {
                    chatDisplay->append(
                        "Greska: Sifrovani fajl nije moguce otvoriti."
                    );

                    encryptedReader->deleteLater();
                    encryptedTemp->deleteLater();
                    return;
                }

                // Formiranje JSON metadata zaglavlja
                QJsonObject metadata;

                metadata["contentType"] = "file";
                metadata["sender"] = "Korisnik";
                metadata["encryptedSize"] =
                    static_cast<double>(result.encryptedSize);
                metadata["sentAt"] =
                    QDateTime::currentDateTime().toString(Qt::ISODate);
                metadata["algorithm"] = algorithmName;
                metadata["originalFileName"] = fileInfo.fileName();
                metadata["originalSize"] =
                    static_cast<double>(result.originalSize);
                metadata["iv"] = QString::fromLatin1(result.iv.toHex());
                metadata["sha1"] =
                    QString::fromLatin1(result.sha1Hash.toHex());

                QByteArray jsonData =
                    QJsonDocument(metadata).toJson(QJsonDocument::Compact);

                // Oznaka 0xF0 predstavlja pocetak prenosa fajla
                QByteArray startPacket;
                startPacket.append(char(0xF0));
                startPacket.append(jsonData);

                if (!sendPacket(startPacket))
                {
                    chatDisplay->append(
                        "Greska: Nema aktivne TCP konekcije."
                    );

                    encryptedReader->deleteLater();
                    encryptedTemp->deleteLater();
                    return;
                }

                chatDisplay->append(
                    "Sifrovanje uspesno: " + fileInfo.fileName()
                );

                chatDisplay->append(
                    "SHA1: " + result.sha1Hash.toHex()
                );

                chatDisplay->append(
                    "Slanje fajla je zapoceto..."
                );

                status->setText("Slanje fajla u toku...");

                sendFileButton->setEnabled(false);

                // Timer koji salje fajl u delovima
                QTimer* fileSendTimer = new QTimer(this);

                connect(fileSendTimer, &QTimer::timeout, this,
                    [this, encryptedReader, encryptedTemp,
                    fileSendTimer, sendFileButton, chatDisplay,
                    status, sendPacket]()
                    {
                        // Ne saljemo nove podatke dok se TCP bafer
                        // previse ne isprazni
                        qint64 pendingClient = tcpClient.bytesToWrite();
                        qint64 pendingServer = tcpServer.bytesToWrite();

                        if (pendingClient > 256 * 1024 ||
                            pendingServer > 256 * 1024)
                        {
                            return;
                        }

                        // Citamo najvise 64 KB
                        QByteArray chunk = encryptedReader->read(64 * 1024);

                        if (!chunk.isEmpty())
                        {
                            // Oznaka 0xF1 predstavlja deo fajla
                            QByteArray chunkPacket;
                            chunkPacket.append(char(0xF1));
                            chunkPacket.append(chunk);

                            if (!sendPacket(chunkPacket))
                            {
                                fileSendTimer->stop();

                                chatDisplay->append(
                                    "Greska: Slanje dela fajla nije uspelo."
                                );

                                status->setText("Slanje fajla neuspesno.");

                                encryptedReader->close();
                                encryptedReader->deleteLater();
                                encryptedTemp->deleteLater();

                                sendFileButton->setEnabled(true);
                                fileSendTimer->deleteLater();

                                return;
                            }

                            return;
                        }

                        // Provera greske pri citanju
                        if (encryptedReader->error() != QFileDevice::NoError)
                        {
                            fileSendTimer->stop();

                            chatDisplay->append(
                                "Greska pri citanju sifrovanog fajla."
                            );

                            status->setText("Slanje fajla neuspesno.");

                            encryptedReader->close();
                            encryptedReader->deleteLater();
                            encryptedTemp->deleteLater();

                            sendFileButton->setEnabled(true);
                            fileSendTimer->deleteLater();

                            return;
                        }

                        // Kada vise nema podataka, saljemo zavrsni paket
                        if (encryptedReader->atEnd())
                        {
                            QByteArray endPacket;
                            endPacket.append(char(0xF2));

                            if (!sendPacket(endPacket))
                            {
                                chatDisplay->append(
                                    "Greska: Zavrsni paket nije poslat."
                                );

                                status->setText("Slanje fajla neuspesno.");
                            }
                            else
                            {
                                chatDisplay->append(
                                    "Fajl je uspesno poslat: " +
                                    QFileInfo(encryptedReader->fileName()).fileName()
                                );

                                status->setText("Slanje fajla zavrseno.");
                            }

                            fileSendTimer->stop();

                            encryptedReader->close();
                            encryptedReader->deleteLater();
                            encryptedTemp->deleteLater();

                            sendFileButton->setEnabled(true);
                            fileSendTimer->deleteLater();
                        }
                    });

                fileSendTimer->start(10);
            });
    
    
    QHBoxLayout* messageLayout = new QHBoxLayout();

    messageLayout->addWidget(messageInput);
    messageLayout->addWidget(sendButton);

    QHBoxLayout* fileLayout = new QHBoxLayout();
    fileLayout->addWidget(sendFileButton);

    // Dodavanje elemenata u glavni raspored
    mainLayout->addWidget(title);
    mainLayout->addWidget(algorithmLabel);
    mainLayout->addWidget(algorithmCombo);
    mainLayout->addWidget(keyInput);
    mainLayout->addLayout(connectionLayout);
    mainLayout->addWidget(status);
    mainLayout->addWidget(chatDisplay);
    mainLayout->addLayout(messageLayout);
    mainLayout->addLayout(fileLayout);

    setCentralWidget(centralWidget);
}
