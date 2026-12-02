
#include <QDebug>
#include <QString>
#include <QByteArray>
#include <iostream>
#include "../algorithms/bifid.h"

void testBifid(const QString& originalText, const char* testName)
{
    QByteArray originalBytes = originalText.toUtf8();

    QString encodedLetters = encodeBytesToLetters(originalBytes);
    QString encrypted = encryptBifid(encodedLetters);
    QString decrypted = decryptBifid(encrypted);

    QByteArray decodedBytes;
    bool success = decodeLettersToBytes(decrypted, decodedBytes);

    bool identical = success && (originalBytes == decodedBytes);

    std::cout << "\nTest: " << testName << std::endl;

    std::cout << "Duzina kodiranog teksta: "
        << encodedLetters.length() << std::endl;

    std::cout << "Dekodiranje uspesno: "
        << (success ? "DA" : "NE") << std::endl;

    std::cout << "Original i rezultat su identicni: "
        << (identical ? "DA" : "NE") << std::endl;
}

int main()
{
    testBifid("", "Prazna poruka");

    testBifid("Hi!", "Poruka sa nepotpunim blokom");

    return 0;
}
