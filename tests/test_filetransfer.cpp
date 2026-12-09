
#include "../files/filetransfer.h"

#include <QCoreApplication>
#include <QDebug>
#include <QFile>
#include <QTemporaryDir>

// Proverava sifrovanje i desifrovanje jedne datoteke
bool testFileTransfer(
    const QByteArray& originalData,
    FileEncryptionAlgorithm algorithm,
    const Rc6Key* rc6Key,
    const QString& testName)
{
    QTemporaryDir tempDir;

    if (!tempDir.isValid())
    {
        qDebug() << "GRESKA: Nije moguce napraviti privremeni folder.";
        return false;
    }

    QString originalPath = tempDir.filePath("original.bin");
    QString encryptedPath = tempDir.filePath("encrypted.bin");
    QString decryptedPath = tempDir.filePath("decrypted.bin");

    // Kreiranje originalne datoteke
    QFile originalFile(originalPath);

    if (!originalFile.open(QIODevice::WriteOnly))
    {
        qDebug() << "GRESKA: Nije moguce kreirati originalnu datoteku.";
        return false;
    }

    originalFile.write(originalData);
    originalFile.close();

    // Sifrovanje datoteke
    FileTransferResult encryptionResult;

    if (!encryptFile(
        originalPath,
        encryptedPath,
        algorithm,
        rc6Key,
        encryptionResult))
    {
        qDebug() << "GRESKA PRI SIFROVANJU:"
            << encryptionResult.errorMessage;
        return false;
    }

    // Desifrovanje datoteke
    FileTransferResult decryptionResult;

    if (!decryptFile(
        encryptedPath,
        decryptedPath,
        algorithm,
        rc6Key,
        encryptionResult.iv,
        encryptionResult.sha1Hash,
        decryptionResult))
    {
        qDebug() << "GRESKA PRI DESIFROVANJU:"
            << decryptionResult.errorMessage;
        return false;
    }

    // Ucitavanje desifrovane datoteke
    QFile decryptedFile(decryptedPath);

    if (!decryptedFile.open(QIODevice::ReadOnly))
    {
        qDebug() << "GRESKA: Nije moguce procitati desifrovanu datoteku.";
        return false;
    }

    QByteArray decryptedData = decryptedFile.readAll();
    decryptedFile.close();

    // Poredjenje originalnih i desifrovanih podataka
    bool identical = (originalData == decryptedData);

    qDebug() << "\nTest:" << testName;
    qDebug() << "Originalna velicina:" << originalData.size();
    qDebug() << "Sifrovana velicina:" << encryptionResult.encryptedSize;
    qDebug() << "Desifrovana velicina:" << decryptedData.size();
    qDebug() << "SHA-1 duzina:" << encryptionResult.sha1Hash.size();
    qDebug() << "Rezultat:" << (identical ? "USPESAN" : "NEUSPESAN");

    return identical;
}



// Proverava da li se otkriva izmena sifrovane datoteke
bool testFileIntegrity(
    FileEncryptionAlgorithm algorithm,
    const Rc6Key* rc6Key,
    const QString& testName)
{
    QTemporaryDir tempDir;

    if (!tempDir.isValid())
    {
        qDebug() << "GRESKA: Nije moguce napraviti privremeni folder.";
        return false;
    }

    QString originalPath = tempDir.filePath("original.bin");
    QString encryptedPath = tempDir.filePath("encrypted.bin");
    QString decryptedPath = tempDir.filePath("decrypted.bin");

    // Kreiranje originalne datoteke
    QFile originalFile(originalPath);

    if (!originalFile.open(QIODevice::WriteOnly))
    {
        qDebug() << "GRESKA: Nije moguce kreirati originalnu datoteku.";
        return false;
    }

    originalFile.write("Ovo je test integriteta.");
    originalFile.close();

    // Sifrovanje datoteke
    FileTransferResult encryptionResult;

    if (!encryptFile(
        originalPath,
        encryptedPath,
        algorithm,
        rc6Key,
        encryptionResult))
    {
        qDebug() << "GRESKA PRI SIFROVANJU:"
            << encryptionResult.errorMessage;
        return false;
    }

    // Otvaranje sifrovane datoteke radi izmene
    QFile encryptedFile(encryptedPath);

    if (!encryptedFile.open(QIODevice::ReadWrite))
    {
        qDebug() << "GRESKA: Nije moguce izmeniti sifrovanu datoteku.";
        return false;
    }

    QByteArray encryptedData = encryptedFile.readAll();

    if (encryptedData.isEmpty())
    {
        qDebug() << "GRESKA: Sifrovana datoteka je prazna.";
        encryptedFile.close();
        return false;
    }

    // Namerno menjamo prvi bajt sifrovanog sadrzaja
    encryptedData[0] = static_cast<char>(encryptedData.at(0) ^ 0x01);

    encryptedFile.seek(0);
    encryptedFile.write(encryptedData);
    encryptedFile.close();

    // Pokusaj desifrovanja izmenjene datoteke
    FileTransferResult decryptionResult;

    bool decrypted = decryptFile(
        encryptedPath,
        decryptedPath,
        algorithm,
        rc6Key,
        encryptionResult.iv,
        encryptionResult.sha1Hash,
        decryptionResult
    );

    // Ocekujemo da desifrovanje bude odbijeno
    bool integrityCheckPassed =
        !decrypted &&
        decryptionResult.errorMessage.contains("Integritet");

    qDebug() << "\nTest integriteta:" << testName;
    qDebug() << "Izmena sifrovanog sadrzaja: IZVRSENA";
    qDebug() << "Desifrovanje odbijeno:" << (!decrypted ? "DA" : "NE");
    qDebug() << "Poruka:" << decryptionResult.errorMessage;
    qDebug() << "Rezultat:"
        << (integrityCheckPassed ? "USPESAN" : "NEUSPESAN");

    return integrityCheckPassed;
}


// Kreira veliku testnu datoteku bez ucitavanja celog sadrzaja u memoriju
bool createTestFile(const QString& path, qint64 size)
{
    QFile file(path);

    if (!file.open(QIODevice::WriteOnly))
    {
        qDebug() << "GRESKA: Nije moguce kreirati testnu datoteku.";
        return false;
    }

    const qint64 chunkSize = 64 * 1024;
    qint64 writtenTotal = 0;

    while (writtenTotal < size)
    {
        qint64 currentSize =
            qMin(chunkSize, size - writtenTotal);

        QByteArray chunk;
        chunk.resize(currentSize);

        // Generisanje ponovljivih binarnih podataka
        for (qint64 i = 0; i < currentSize; i++)
        {
            chunk[i] = static_cast<char>(
                (writtenTotal + i) % 256
                );
        }

        if (file.write(chunk) != currentSize)
        {
            qDebug() << "GRESKA: Upis testne datoteke nije uspeo.";
            file.close();
            return false;
        }

        writtenTotal += currentSize;
    }

    file.close();
    return true;
}


// Poredi dve datoteke deo po deo
bool compareFiles(
    const QString& firstPath,
    const QString& secondPath)
{
    QFile firstFile(firstPath);
    QFile secondFile(secondPath);

    if (!firstFile.open(QIODevice::ReadOnly) ||
        !secondFile.open(QIODevice::ReadOnly))
    {
        return false;
    }

    const qint64 chunkSize = 64 * 1024;

    while (true)
    {
        QByteArray firstChunk = firstFile.read(chunkSize);
        QByteArray secondChunk = secondFile.read(chunkSize);

        if (firstChunk != secondChunk)
            return false;

        if (firstChunk.isEmpty())
            break;
    }

    return firstFile.error() == QFileDevice::NoError &&
        secondFile.error() == QFileDevice::NoError;
}


// Testira sifrovanje i desifrovanje velike datoteke
bool testLargeFileTransfer(
    qint64 fileSize,
    FileEncryptionAlgorithm algorithm,
    const Rc6Key* rc6Key,
    const QString& algorithmName)
{
    QTemporaryDir tempDir;

    if (!tempDir.isValid())
    {
        qDebug() << "GRESKA: Nije moguce napraviti privremeni folder.";
        return false;
    }

    QString originalPath = tempDir.filePath("original.bin");
    QString encryptedPath = tempDir.filePath("encrypted.bin");
    QString decryptedPath = tempDir.filePath("decrypted.bin");

    // Kreiranje velike originalne datoteke
    if (!createTestFile(originalPath, fileSize))
        return false;

    // Sifrovanje
    FileTransferResult encryptionResult;

    if (!encryptFile(
        originalPath,
        encryptedPath,
        algorithm,
        rc6Key,
        encryptionResult))
    {
        qDebug() << "GRESKA PRI SIFROVANJU:"
            << encryptionResult.errorMessage;

        return false;
    }

    // Desifrovanje
    FileTransferResult decryptionResult;

    if (!decryptFile(
        encryptedPath,
        decryptedPath,
        algorithm,
        rc6Key,
        encryptionResult.iv,
        encryptionResult.sha1Hash,
        decryptionResult))
    {
        qDebug() << "GRESKA PRI DESIFROVANJU:"
            << decryptionResult.errorMessage;

        return false;
    }

    // Poredjenje originalne i desifrovane datoteke
    bool identical = compareFiles(
        originalPath,
        decryptedPath
    );

    qDebug() << "\nTest velike datoteke:" << algorithmName;
    qDebug() << "Originalna velicina:" << fileSize;
    qDebug() << "Sifrovana velicina:"
        << encryptionResult.encryptedSize;
    qDebug() << "Desifrovana velicina:"
        << decryptionResult.originalSize;
    qDebug() << "SHA-1 duzina:"
        << encryptionResult.sha1Hash.size();
    qDebug() << "Datoteke su identicne:"
        << (identical ? "DA" : "NE");
    qDebug() << "Rezultat:"
        << (identical ? "USPESAN" : "NEUSPESAN");

    return identical;
}


int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);

    // Generisanje RC6 kljuca za testiranje
    QByteArray keyBytes =
        QByteArray::fromHex("000102030405060708090A0B0C0D0E0F");

    Rc6Key rc6Key;

    if (!generateRc6Key(keyBytes, rc6Key))
    {
        qDebug() << "GRESKA: RC6 kljuc nije generisan.";
        return 1;
    }

    // Testni podaci razlicitih velicina
    QByteArray testData[] = {
        QByteArray(), // Prazna datoteka

        QByteArray("ABC"), // 3 bajta

        QByteArray("Ovo je test datoteka."), // Tekstualni podaci

        QByteArray::fromHex(
            "00010203040506070809"
            "0A0B0C0D0E0F"
            "FFFEFD"
        ) // Binarni podaci
    };

    QString testNames[] = {
        "Prazna datoteka",
        "Datoteka od 3 bajta",
        "Tekstualna datoteka",
        "Binarna datoteka"
    };

    bool allTestsPassed = true;

    // Testiranje Bifid algoritma
    qDebug() << "\n========== BIFID TESTOVI ==========";

    for (int i = 0; i < 4; i++)
    {
        if (!testFileTransfer(
            testData[i],
            FileEncryptionAlgorithm::Bifid,
            nullptr,
            testNames[i]))
        {
            allTestsPassed = false;
        }
    }

    // Testiranje RC6-OFB algoritma
    qDebug() << "\n========== RC6-OFB TESTOVI ==========";

    for (int i = 0; i < 4; i++)
    {
        if (!testFileTransfer(
            testData[i],
            FileEncryptionAlgorithm::Rc6OFB,
            &rc6Key,
            testNames[i]))
        {
            allTestsPassed = false;
        }
    }


    // Testiranje integriteta Bifid algoritma
    qDebug() << "\n========== BIFID TESTOVI INTEGRITETA ==========";

    if (!testFileIntegrity(
        FileEncryptionAlgorithm::Bifid,
        nullptr,
        "Bifid - izmena sifrovane datoteke"))
    {
        allTestsPassed = false;
    }

    // Testiranje integriteta RC6-OFB algoritma
    qDebug() << "\n========== RC6-OFB TESTOVI INTEGRITETA ==========";

    if (!testFileIntegrity(
        FileEncryptionAlgorithm::Rc6OFB,
        &rc6Key,
        "RC6-OFB - izmena sifrovane datoteke"))
    {
        allTestsPassed = false;
    }

    // Testiranje velikih datoteka
    qDebug() << "\n========== TESTOVI VELIKIH DATOTEKA ==========";

    // Velicine oko granice Bifid bloka i RC6 bloka
    qint64 largeFileSizes[] = {
        65534,
        65535,
        65536,
        65537,
        1024 * 1024 + 13,
        10 * 1024 * 1024 + 37
    };

    for (qint64 size : largeFileSizes)
    {
        qDebug() << "\n--------------------------------";
        qDebug() << "VELICINA DATOTEKE:" << size << "bajta";

        // Bifid
        if (!testLargeFileTransfer(
            size,
            FileEncryptionAlgorithm::Bifid,
            nullptr,
            "Bifid"))
        {
            allTestsPassed = false;
        }

        // RC6-OFB
        if (!testLargeFileTransfer(
            size,
            FileEncryptionAlgorithm::Rc6OFB,
            &rc6Key,
            "RC6-OFB"))
        {
            allTestsPassed = false;
        }
    }

    if (allTestsPassed)
    {
        qDebug() << "\nSVI TESTOVI SU USPESNI!";
        return 0;
    }

    qDebug() << "\nNEKI TESTOVI NISU USPESNI!";
    return 1;
}
