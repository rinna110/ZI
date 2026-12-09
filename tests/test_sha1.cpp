
#include <QCoreApplication>
#include <QDebug>

#include "../algorithms/sha1.h"

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);

    // Test 1: Prazan tekst
    QByteArray result1 = computeSha1("");

    QByteArray expected1 =
        "da39a3ee5e6b4b0d3255bfef95601890afd80709";

    qDebug() << "Test 1 - Prazan tekst:";
    qDebug() << "Dobijeno:  " << result1.toHex();
    qDebug() << "Ocekivano: " << expected1;

    if (result1.toHex() != expected1)
        qDebug() << "REZULTAT: NEUSPESAN";
    else
        qDebug() << "REZULTAT: USPESAN";


    // Test 2: Tekst "abc"
    QByteArray result2 = computeSha1("abc");

    QByteArray expected2 =
        "a9993e364706816aba3e25717850c26c9cd0d89d";

    qDebug() << "\nTest 2 - abc:";
    qDebug() << "Dobijeno:  " << result2.toHex();
    qDebug() << "Ocekivano: " << expected2;

    if (result2.toHex() != expected2)
        qDebug() << "REZULTAT: NEUSPESAN";
    else
        qDebug() << "REZULTAT: USPESAN";


    // Test 3: Tekst "hello"
    QByteArray result3 = computeSha1("hello");

    QByteArray expected3 =
        "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d";

    qDebug() << "\nTest 3 - hello:";
    qDebug() << "Dobijeno:  " << result3.toHex();
    qDebug() << "Ocekivano: " << expected3;

    if (result3.toHex() != expected3)
        qDebug() << "REZULTAT: NEUSPESAN";
    else
        qDebug() << "REZULTAT: USPESAN";


    // Test 4: Inkrementalna obrada podataka
    Sha1Context context;

    initializeSha1(context);

    updateSha1(context, "Ovo je ");
    updateSha1(context, "jedan ");
    updateSha1(context, "test.");

    QByteArray incrementalResult = finalizeSha1(context);

    QByteArray normalResult = computeSha1("Ovo je jedan test.");

    qDebug() << "\nTest 4 - Inkrementalna obrada:";
    qDebug() << "Dobijeno: " << incrementalResult.toHex();
    qDebug() << "Ocekivano:" << normalResult.toHex();

    if (incrementalResult != normalResult)
        qDebug() << "REZULTAT: NEUSPESAN";
    else
        qDebug() << "REZULTAT: USPESAN";

    return 0;
}
