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

    qDebug() << "SVI RC6-OFB TESTOVI USPESNI!";

    qDebug() << "RC6 TEST USPESAN!";
    return 0;
}