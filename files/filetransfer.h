
#pragma once

#include <QByteArray>
#include <QString>
#include <QtGlobal>

#include "../algorithms/rc6.h"

// Algoritmi koje korisnik moze da izabere za datoteku
enum class FileEncryptionAlgorithm
{
    Bifid = 1,
    Rc6OFB = 2
};

// Informacije o rezultatu obrade datoteke
struct FileTransferResult
{
    bool success = false;

    QString errorMessage;
    QString originalFileName;
    QString algorithmName;

    qint64 originalSize = 0;
    qint64 encryptedSize = 0;

    QByteArray iv;
    QByteArray sha1Hash;
};

// Sifrovanje datoteke
bool encryptFile(
    const QString& sourcePath,
    const QString& encryptedPath,
    FileEncryptionAlgorithm algorithm,
    const Rc6Key* rc6Key,
    FileTransferResult& result
);

// Desifrovanje datoteke
bool decryptFile(
    const QString& encryptedPath,
    const QString& destinationPath,
    FileEncryptionAlgorithm algorithm,
    const Rc6Key* rc6Key,
    const QByteArray& iv,
    const QByteArray& expectedSha1,
    FileTransferResult& result
);
