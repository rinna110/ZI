#ifndef BIFID_H
#define BIFID_H

#include <QString>
#include <QByteArray>

//pretvara bajtove u slova koristeći Bifid šifru
QString encodeBytesToLetters(const QByteArray& data);

//pretvara slova u bajtove koristeći Bifid šifru
bool decodeLettersToBytes(const QString& letters,QByteArray& result);

//vraca sifrovanu poruku koristeći Bifid šifru
QString encryptBifid(const QString& letters);

//vraca desifrovanu poruku koristeći Bifid šifru
QString decryptBifid(const QString& letters);

#endif