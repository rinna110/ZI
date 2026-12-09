#include "../algorithms/rc6.h"

#include <QDebug>

int main()
{
    // Poznati testni kljuc
    QByteArray keyBytes =
        QByteArray::fromHex("000102030405060708090A0B0C0D0E0F");

    // Poznati ulazni blok
    QByteArray original =
        QByteArray::fromHex("000102030405060708090A0B0C0D0E0F");

    // Ocekivani rezultat sifrovanja
    QByteArray expected =
        QByteArray::fromHex("3A96F9C7F6755CFE46F00E3DCD5D2A3C");

    Rc6Key key;

    if (!generateRc6Key(keyBytes, key))
    {
        qDebug() << "Greska pri generisanju kljuca!";
        return 1;
    }

    // Sifrovanje
    QByteArray encrypted = encryptRc6Block(original, key);

    qDebug() << "Original:" << original.toHex();
    qDebug() << "Sifrovano:" << encrypted.toHex();
    qDebug() << "Ocekivano:" << expected.toHex();

    if (encrypted != expected)
    {
        qDebug() << "RC6 TEST NIJE USPESAN!";
        return 1;
    }

    // Desifrovanje
    QByteArray decrypted = decryptRc6Block(encrypted, key);

    qDebug() << "Desifrovano:" << decrypted.toHex();

    if (decrypted != original)
    {
        qDebug() << "GRESKA PRI DESIFROVANJU!";
        return 1;
    }

    qDebug() << "RC6 TEST USPESAN!";
    // OFB testiranje
    QByteArray iv;
    generateRc6IV(iv);

    qDebug() << "Generisani IV:" << iv.toHex();
    qDebug() << "Duzina IV-a:" << iv.size();

    if (iv.size() != 16)
    {
        qDebug() << "GRESKA PRI GENERISANJU IV-A!";
        return 1;
    }

    QByteArray secondIV;
    generateRc6IV(secondIV);

    qDebug() << "Drugi IV:" << secondIV.toHex();

    if (iv == secondIV)
    {
        qDebug() << "UPOZORENJE: IV vrednosti su iste!";
        return 1;
    }

    QByteArray testInputs[] = {
        QByteArray(), // Prazan ulaz
        QByteArray::fromHex("01020304050607"), // 7 bajtova
        QByteArray::fromHex("000102030405060708090A0B0C0D0E0F"), // 16 bajtova
        QByteArray::fromHex(
            "000102030405060708090A0B0C0D0E0F"
            "101112131415161718191A1B1C2D3E4F"
            "505152"
        ) // 35 bajtova
    };

    for (int i = 0; i < 4; i++)
    {
        QByteArray encryptedData;
        QByteArray decryptedData;

        // Sifrovanje
        if (!processRc6OFB(testInputs[i], key, iv, encryptedData))
        {
            qDebug() << "Greska pri OFB sifrovanju!";
            return 1;
        }

        // Desifrovanje
        if (!processRc6OFB(encryptedData, key, iv, decryptedData))
        {
            qDebug() << "Greska pri OFB desifrovanju!";
            return 1;
        }

        qDebug() << "OFB test:" << i + 1;
        qDebug() << "Duzina originala:" << testInputs[i].size();
        qDebug() << "Sifrovani podaci:" << encryptedData.toHex();
        qDebug() << "Desifrovani podaci:" << decryptedData.toHex();

        if (decryptedData != testInputs[i])
        {
            qDebug() << "OFB TEST NIJE USPESAN!";
            return 1;
        }
    }
    // Test 5: RC6-OFB obrada podataka u delovima

    QByteArray chunkTestData;

    // Formiramo ulaz od 53 bajta
    for (int i = 0; i < 53; i++)
    {
        chunkTestData.append(static_cast<char>(i));
    }

    // Prvo sifrujemo celu poruku odjednom
    QByteArray encryptedWhole;

    if (!processRc6OFB(chunkTestData, key, iv, encryptedWhole))
    {
        qDebug() << "GRESKA PRI SIFROVANJU CELOG ULAZA!";
        return 1;
    }

    // Sada sifrujemo isti ulaz u delovima
    Rc6OFBState encryptState;

    if (!initializeRc6OFB(encryptState, iv))
    {
        qDebug() << "GRESKA PRI INICIJALIZACIJI RC6-OFB STANJA!";
        return 1;
    }

    QByteArray encryptedChunks;

    int encryptionChunks[] = { 10, 15, 28 };
    int offset = 0;

    for (int i = 0; i < 3; i++)
    {
        QByteArray inputChunk =
            chunkTestData.mid(offset, encryptionChunks[i]);

        QByteArray encryptedChunk;

        if (!processRc6OFBChunk(
            inputChunk, key, encryptState, encryptedChunk))
        {
            qDebug() << "GRESKA PRI SIFROVANJU DELA!";
            return 1;
        }

        encryptedChunks.append(encryptedChunk);
        offset += encryptionChunks[i];
    }

    qDebug() << "\nTest 5 - RC6-OFB sifrovanje u delovima:";
    qDebug() << "Sifrovanje cele poruke:" << encryptedWhole.toHex();
    qDebug() << "Sifrovanje u delovima:" << encryptedChunks.toHex();

    if (encryptedWhole != encryptedChunks)
    {
        qDebug() << "TEST NIJE USPESAN - REZULTATI SE RAZLIKUJU!";
        return 1;
    }

    qDebug() << "SIFROVANJE U DELOVIMA: USPESNO!";

    // Desifrovanje sifrovanih podataka u drugacijim delovima
    Rc6OFBState decryptState;

    if (!initializeRc6OFB(decryptState, iv))
    {
        qDebug() << "GRESKA PRI INICIJALIZACIJI STANJA ZA DESIFROVANJE!";
        return 1;
    }

    QByteArray decryptedChunks;

    int decryptionChunks[] = { 7, 16, 3, 27 };
    offset = 0;

    for (int i = 0; i < 4; i++)
    {
        QByteArray inputChunk =
            encryptedChunks.mid(offset, decryptionChunks[i]);

        QByteArray decryptedChunk;

        if (!processRc6OFBChunk(
            inputChunk, key, decryptState, decryptedChunk))
        {
            qDebug() << "GRESKA PRI DESIFROVANJU DELA!";
            return 1;
        }

        decryptedChunks.append(decryptedChunk);
        offset += decryptionChunks[i];
    }

    qDebug() << "Desifrovani podaci:" << decryptedChunks.toHex();

    if (decryptedChunks != chunkTestData)
    {
        qDebug() << "TEST NIJE USPESAN - PODACI NISU VRACENI!";
        return 1;
    }

    qDebug() << "DESIFROVANJE U DELOVIMA: USPESNO!";
    qDebug() << "SVI RC6-OFB TESTOVI USPESNI!";

    qDebug() << "RC6 TEST USPESAN!";
    return 0;
}