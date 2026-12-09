#ifndef SHA1_H
#define SHA1_H

#include <QByteArray>
#include <QtGlobal>
#include <cstdint>

// Stanje SHA-1 algoritma tokom obrade podataka
struct Sha1Context
{
    uint32_t hash[5];

    QByteArray buffer;

    quint64 totalBytes = 0;

    bool finalized = false;
};

// Priprema SHA-1 za obradu nove poruke
void initializeSha1(Sha1Context& context);

// Dodaje novi deo podataka u SHA-1 obradu
void updateSha1(Sha1Context& context, const QByteArray& data);

// Zavrsava obradu i vraca konacnu SHA-1 vrednost
QByteArray finalizeSha1(Sha1Context& context);

// Izracunava SHA-1 za ceo QByteArray
QByteArray computeSha1(const QByteArray& data);

#endif