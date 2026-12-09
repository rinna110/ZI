
#include "../algorithms/bifid.h"
#include "../algorithms/sha1.h"

#include "filetransfer.h"

#include <QFile>
#include <QFileInfo>

// Velicina bloka za RC6-OFB obradu
static const qint64 CHUNK_SIZE = 64 * 1024;

// Velicine blokova za Bifid moraju biti poravnate
// sa njegovim periodom od 5 slova.
//
// 5 bajtova originala postaje 10 slova.
// Zato koristimo 65535 bajtova pri sifrovanju
// i 65530 slova pri desifrovanju.
static const qint64 BIFID_INPUT_CHUNK_SIZE = 65535;
static const qint64 BIFID_ENCRYPTED_CHUNK_SIZE = 65530;


// Cita deo datoteke, sve dok ne popuni blok ili ne dodje do kraja datoteke.
// Koristi se za Bifid kako bi granice blokova bile pravilno poravnate.
static bool readAlignedChunk(
    QFile& file,
    qint64 maxSize,
    QByteArray& chunk)
{
    chunk.clear();

    while (chunk.size() < maxSize)
    {
        QByteArray part = file.read(maxSize - chunk.size());

        if (part.isEmpty())
        {
            if (file.error() != QFileDevice::NoError)
                return false;

            break;
        }

        chunk.append(part);
    }

    return true;
}


// Upisuje sve bajtove, cak i ako QFile::write ne upise
// ceo blok u jednom pozivu.
static bool writeAll(QFile& file, const QByteArray& data)
{
    qint64 offset = 0;

    while (offset < data.size())
    {
        qint64 written = file.write(
            data.constData() + offset,
            data.size() - offset
        );

        if (written <= 0)
            return false;

        offset += written;
    }

    return true;
}


// Sifrovanje datoteke
bool encryptFile(
    const QString& sourcePath,
    const QString& encryptedPath,
    FileEncryptionAlgorithm algorithm,
    const Rc6Key* rc6Key,
    FileTransferResult& result)
{
    result = FileTransferResult();

    // Otvaranje originalne datoteke
    QFile sourceFile(sourcePath);

    if (!sourceFile.open(QIODevice::ReadOnly))
    {
        result.errorMessage =
            "Nije moguce otvoriti originalnu datoteku.";

        return false;
    }

    // Cuvanje informacija o originalnoj datoteci
    QFileInfo fileInfo(sourcePath);

    result.originalFileName = fileInfo.fileName();
    result.originalSize = sourceFile.size();

    // Otvaranje izlazne datoteke
    QFile encryptedFile(encryptedPath);

    if (!encryptedFile.open(QIODevice::WriteOnly))
    {
        result.errorMessage =
            "Nije moguce sacuvati sifrovanu datoteku.";

        sourceFile.close();
        return false;
    }

    // Inicijalizacija inkrementalnog SHA-1 algoritma
    Sha1Context hashContext;
    initializeSha1(hashContext);

    // Za RC6-OFB se i IV ukljucuje u SHA-1 vrednost
    if (algorithm == FileEncryptionAlgorithm::Rc6OFB)
    {
        // Provera RC6 kljuca
        if (rc6Key == nullptr ||
            !rc6Key->valid ||
            rc6Key->roundKeys.size() != 44)
        {
            result.errorMessage = "RC6 kljuc nije ispravan.";

            encryptedFile.close();
            encryptedFile.remove();
            sourceFile.close();

            return false;
        }

        // Generisanje IV vrednosti
        generateRc6IV(result.iv);

        updateSha1(hashContext, result.iv);

        result.algorithmName = "RC6-OFB";
    }
    else if (algorithm == FileEncryptionAlgorithm::Bifid)
    {
        result.algorithmName = "Bifid";
    }
    else
    {
        result.errorMessage = "Nepoznat algoritam.";

        encryptedFile.close();
        encryptedFile.remove();
        sourceFile.close();

        return false;
    }

    // Stanje RC6-OFB algoritma
    Rc6OFBState rc6State;

    if (algorithm == FileEncryptionAlgorithm::Rc6OFB)
    {
        if (!initializeRc6OFB(rc6State, result.iv))
        {
            result.errorMessage =
                "Inicijalizacija RC6-OFB algoritma nije uspela.";

            encryptedFile.close();
            encryptedFile.remove();
            sourceFile.close();

            return false;
        }
    }

    // Obrada datoteke deo po deo
    while (!sourceFile.atEnd())
    {
        QByteArray inputChunk;
        QByteArray encryptedChunk;

        // Bifid zahteva blokove poravnate sa 5 bajtova
        if (algorithm == FileEncryptionAlgorithm::Bifid)
        {
            if (!readAlignedChunk(
                sourceFile,
                BIFID_INPUT_CHUNK_SIZE,
                inputChunk))
            {
                result.errorMessage =
                    "Greska prilikom citanja originalne datoteke.";

                break;
            }

            if (inputChunk.isEmpty())
                break;

            // Pretvaranje bajtova u slova
            QString letters = encodeBytesToLetters(inputChunk);

            // Bifid sifrovanje
            QString encryptedLetters = encryptBifid(letters);

            // Pretvaranje sifrovanih slova u bajtove
            encryptedChunk = encryptedLetters.toLatin1();
        }
        else
        {
            // RC6-OFB cita blokove od 64 KB
            inputChunk = sourceFile.read(CHUNK_SIZE);

            if (inputChunk.isEmpty())
            {
                if (sourceFile.error() != QFileDevice::NoError)
                {
                    result.errorMessage =
                        "Greska prilikom citanja originalne datoteke.";
                }

                break;
            }

            // RC6-OFB obrada uz cuvanje stanja izmedju blokova
            if (!processRc6OFBChunk(
                inputChunk,
                *rc6Key,
                rc6State,
                encryptedChunk))
            {
                result.errorMessage =
                    "RC6-OFB sifrovanje nije uspelo.";

                break;
            }
        }

        // Upis sifrovanog bloka
        if (!writeAll(encryptedFile, encryptedChunk))
        {
            result.errorMessage =
                "Greska prilikom upisa sifrovane datoteke.";

            break;
        }

        // Postepeno racunanje SHA-1 vrednosti
        updateSha1(hashContext, encryptedChunk);

        result.encryptedSize += encryptedChunk.size();
    }

    // Provera da li je doslo do greske pri citanju
    if (sourceFile.error() != QFileDevice::NoError &&
        result.errorMessage.isEmpty())
    {
        result.errorMessage =
            "Greska prilikom citanja originalne datoteke.";
    }

    sourceFile.close();
    encryptedFile.close();

    // Ako je doslo do greske, uklanjamo nepotpunu datoteku
    if (!result.errorMessage.isEmpty())
    {
        encryptedFile.remove();
        return false;
    }

    // Zavrsavanje SHA-1 obrade
    result.sha1Hash = finalizeSha1(hashContext);

    if (result.sha1Hash.size() != 20)
    {
        result.errorMessage =
            "Greska prilikom racunanja SHA-1 vrednosti.";

        encryptedFile.remove();
        return false;
    }

    result.success = true;

    return true;
}


// Desifrovanje datoteke
bool decryptFile(
    const QString& encryptedPath,
    const QString& destinationPath,
    FileEncryptionAlgorithm algorithm,
    const Rc6Key* rc6Key,
    const QByteArray& iv,
    const QByteArray& expectedSha1,
    FileTransferResult& result)
{
    result = FileTransferResult();

    // Otvaranje sifrovane datoteke
    QFile encryptedFile(encryptedPath);

    if (!encryptedFile.open(QIODevice::ReadOnly))
    {
        result.errorMessage =
            "Nije moguce otvoriti sifrovanu datoteku.";

        return false;
    }

    result.encryptedSize = encryptedFile.size();

    // -------------------------------------------------
    // PRVI PROLAZ: PROVERA INTEGRITETA
    // -------------------------------------------------

    // Inicijalizacija SHA-1 algoritma
    Sha1Context hashContext;
    initializeSha1(hashContext);

    // IV se ukljucuje u hash, isto kao pri sifrovanju
    updateSha1(hashContext, iv);

    // Citamo sifrovanu datoteku u blokovima
    while (!encryptedFile.atEnd())
    {
        QByteArray chunk = encryptedFile.read(CHUNK_SIZE);

        if (chunk.isEmpty())
        {
            if (encryptedFile.error() != QFileDevice::NoError)
            {
                result.errorMessage =
                    "Greska prilikom citanja sifrovane datoteke.";

                encryptedFile.close();
                return false;
            }

            break;
        }

        updateSha1(hashContext, chunk);
    }

    if (encryptedFile.error() != QFileDevice::NoError)
    {
        result.errorMessage =
            "Greska prilikom citanja sifrovane datoteke.";

        encryptedFile.close();
        return false;
    }

    // Dobijanje izracunate SHA-1 vrednosti
    QByteArray computedSha1 = finalizeSha1(hashContext);

    // Poredjenje sa ocekivanom SHA-1 vrednoscu
    if (computedSha1 != expectedSha1)
    {
        result.errorMessage =
            "Integritet datoteke nije potvrdjen. "
            "Sadrzaj je mozda izmenjen tokom prenosa.";

        encryptedFile.close();
        return false;
    }

    // Integritet je potvrdjen
    result.sha1Hash = computedSha1;

    // Vraca se na pocetak sifrovane datoteke
    if (!encryptedFile.seek(0))
    {
        result.errorMessage =
            "Nije moguce ponovo procitati sifrovanu datoteku.";

        encryptedFile.close();
        return false;
    }

    // -------------------------------------------------
    // DRUGI PROLAZ: DESIFROVANJE
    // -------------------------------------------------

    // Provera izabranog algoritma
    if (algorithm == FileEncryptionAlgorithm::Rc6OFB)
    {
        if (rc6Key == nullptr ||
            !rc6Key->valid ||
            rc6Key->roundKeys.size() != 44 ||
            iv.size() != 16)
        {
            result.errorMessage =
                "RC6 kljuc ili IV vrednost nisu ispravni.";

            encryptedFile.close();
            return false;
        }

        result.algorithmName = "RC6-OFB";
        result.iv = iv;
    }
    else if (algorithm == FileEncryptionAlgorithm::Bifid)
    {
        result.algorithmName = "Bifid";
    }
    else
    {
        result.errorMessage = "Nepoznat algoritam.";

        encryptedFile.close();
        return false;
    }

    // Inicijalizacija RC6-OFB stanja
    Rc6OFBState rc6State;

    if (algorithm == FileEncryptionAlgorithm::Rc6OFB)
    {
        if (!initializeRc6OFB(rc6State, iv))
        {
            result.errorMessage =
                "Inicijalizacija RC6-OFB algoritma nije uspela.";

            encryptedFile.close();
            return false;
        }
    }

    // Otvaranje datoteke za cuvanje originalnog sadrzaja
    QFile destinationFile(destinationPath);

    if (!destinationFile.open(QIODevice::WriteOnly))
    {
        result.errorMessage =
            "Nije moguce sacuvati desifrovanu datoteku.";

        encryptedFile.close();
        return false;
    }

    bool decryptionSuccess = true;

    // Obrada sifrovane datoteke deo po deo
    while (!encryptedFile.atEnd())
    {
        QByteArray encryptedChunk;
        QByteArray originalChunk;

        if (algorithm == FileEncryptionAlgorithm::Bifid)
        {
            // Bifid sifrovani podaci imaju po 2 slova za svaki bajt.
            // Zato citamo blokove koji su deljivi sa 10.
            if (!readAlignedChunk(
                encryptedFile,
                BIFID_ENCRYPTED_CHUNK_SIZE,
                encryptedChunk))
            {
                result.errorMessage =
                    "Greska prilikom citanja sifrovane datoteke.";

                decryptionSuccess = false;
                break;
            }

            if (encryptedChunk.isEmpty())
                break;

            // Pretvaranje sifrovanih bajtova u slova
            QString encryptedLetters =
                QString::fromLatin1(encryptedChunk);

            // Bifid desifrovanje
            QString decryptedLetters =
                decryptBifid(encryptedLetters);

            // Pretvaranje slova u originalne bajtove
            if (!decodeLettersToBytes(
                decryptedLetters,
                originalChunk))
            {
                result.errorMessage =
                    "Bifid desifrovanje nije uspelo.";

                decryptionSuccess = false;
                break;
            }
        }
        else
        {
            // RC6-OFB cita blokove od 64 KB
            encryptedChunk = encryptedFile.read(CHUNK_SIZE);

            if (encryptedChunk.isEmpty())
            {
                if (encryptedFile.error() != QFileDevice::NoError)
                {
                    result.errorMessage =
                        "Greska prilikom citanja sifrovane datoteke.";

                    decryptionSuccess = false;
                }

                break;
            }

            // RC6-OFB desifrovanje uz cuvanje stanja
            if (!processRc6OFBChunk(
                encryptedChunk,
                *rc6Key,
                rc6State,
                originalChunk))
            {
                result.errorMessage =
                    "RC6-OFB desifrovanje nije uspelo.";

                decryptionSuccess = false;
                break;
            }
        }

        // Upis desifrovanog bloka
        if (!writeAll(destinationFile, originalChunk))
        {
            result.errorMessage =
                "Greska prilikom cuvanja desifrovane datoteke.";

            decryptionSuccess = false;
            break;
        }

        result.originalSize += originalChunk.size();
    }

    if (encryptedFile.error() != QFileDevice::NoError)
    {
        if (result.errorMessage.isEmpty())
        {
            result.errorMessage =
                "Greska prilikom citanja sifrovane datoteke.";
        }

        decryptionSuccess = false;
    }

    encryptedFile.close();
    destinationFile.close();

    // Ako desifrovanje nije uspelo, uklanjamo nepotpun rezultat
    if (!decryptionSuccess)
    {
        destinationFile.remove();
        return false;
    }

    result.originalFileName =
        QFileInfo(destinationPath).fileName();

    result.success = true;

    return true;
}