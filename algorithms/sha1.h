#ifndef SHA1_H
#define SHA1_H

#include <QByteArray>

//izracunava SHA-1 heš vrednost za dati ulazni niz bajtova
QByteArray computeSha1(const QByteArray& data);

#endif