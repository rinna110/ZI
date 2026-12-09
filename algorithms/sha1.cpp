#include "sha1.h"
#include <cstdint>

// Rotacija 32-bitne vrednosti ulevo
static uint32_t rotateLeft(uint32_t value, int bits)
{
    return (value << bits) | (value >> (32 - bits));
}

// Obradjuje jedan blok od 64 bajta
static void processSha1Block(Sha1Context& context, const char* block)
{
    uint32_t w[80];

    // Prvih 16 reci formiramo iz bloka od 64 bajta
    for (int j = 0; j < 16; ++j)
    {
        int pos = j * 4;

        w[j] =
            (static_cast<uint32_t>(static_cast<unsigned char>(block[pos])) << 24) |
            (static_cast<uint32_t>(static_cast<unsigned char>(block[pos + 1])) << 16) |
            (static_cast<uint32_t>(static_cast<unsigned char>(block[pos + 2])) << 8) |
            (static_cast<uint32_t>(static_cast<unsigned char>(block[pos + 3])));
    }

    // Preostalih 64 reci dobijamo pomocu XOR i rotacija
    for (int j = 16; j < 80; ++j)
    {
        w[j] = rotateLeft(
            w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16],
            1
        );
    }

    // Inicijalizacija radnih registara
    uint32_t a = context.hash[0];
    uint32_t b = context.hash[1];
    uint32_t c = context.hash[2];
    uint32_t d = context.hash[3];
    uint32_t e = context.hash[4];

    // Glavna petlja SHA-1 algoritma
    for (int j = 0; j < 80; ++j)
    {
        uint32_t f, k;

        // Prvih 20 iteracija
        if (j < 20)
        {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999;
        }
        // Iteracije od 20 do 39
        else if (j < 40)
        {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        }
        // Iteracije od 40 do 59
        else if (j < 60)
        {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        }
        // Iteracije od 60 do 79
        else
        {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }

        uint32_t temp = rotateLeft(a, 5) + f + e + k + w[j];

        // Azuriranje radnih registara
        e = d;
        d = c;
        c = rotateLeft(b, 30);
        b = a;
        a = temp;
    }

    // Dodavanje rezultata obrade bloka u hash registre
    context.hash[0] += a;
    context.hash[1] += b;
    context.hash[2] += c;
    context.hash[3] += d;
    context.hash[4] += e;
}

// Priprema SHA-1 za obradu nove poruke
void initializeSha1(Sha1Context& context)
{
    // Pocetne vrednosti hash registara
    context.hash[0] = 0x67452301;
    context.hash[1] = 0xEFCDAB89;
    context.hash[2] = 0x98BADCFE;
    context.hash[3] = 0x10325476;
    context.hash[4] = 0xC3D2E1F0;

    context.buffer.clear();
    context.totalBytes = 0;
    context.finalized = false;
}

// Dodaje novi deo podataka u SHA-1 obradu
void updateSha1(Sha1Context& context, const QByteArray& data)
{
    // Nije dozvoljeno dodavanje podataka nakon zavrsetka obrade
    if (context.finalized || data.isEmpty())
        return;

    context.totalBytes += static_cast<quint64>(data.size());

    qsizetype offset = 0;

    // Ako vec imamo nepotpun blok od ranije, prvo ga dopunjavamo
    if (!context.buffer.isEmpty())
    {
        qsizetype needed = 64 - context.buffer.size();
        qsizetype bytesToCopy = qMin(needed, data.size());

        context.buffer.append(data.constData(), bytesToCopy);
        offset += bytesToCopy;

        // Ako sada imamo pun blok, obradjujemo ga
        if (context.buffer.size() == 64)
        {
            processSha1Block(context, context.buffer.constData());
            context.buffer.clear();
        }
    }

    // Direktno obradjujemo sve potpune blokove od 64 bajta
    while (offset + 64 <= data.size())
    {
        processSha1Block(context, data.constData() + offset);
        offset += 64;
    }

    // Preostale bajtove cuvamo za sledeci poziv updateSha1
    if (offset < data.size())
    {
        context.buffer.append(data.constData() + offset,data.size() - offset);
    }
}

// Zavrsava obradu i vraca konacnu SHA-1 vrednost
QByteArray finalizeSha1(Sha1Context& context)
{
    // Ako je obrada vec zavrsena, ne racunamo hash ponovo
    if (context.finalized)
        return QByteArray();

    // Originalna duzina poruke u bitovima
    quint64 originalBitLength = context.totalBytes * 8;

    // Dodavanje bita 1
    context.buffer.append(static_cast<char>(0x80));

    // Dopunjavanje nulama dok ne ostane 8 bajtova za duzinu
    while (context.buffer.size() % 64 != 56)
    {
        context.buffer.append(static_cast<char>(0x00));
    }

    // Dodavanje originalne duzine kao 64-bitnog big-endian broja
    for (int i = 7; i >= 0; --i)
    {
        context.buffer.append(static_cast<char>((originalBitLength >> (i * 8)) & 0xFF));
    }

    // Obrada zavrsnih blokova
    for (qsizetype i = 0; i < context.buffer.size(); i += 64)
    {
        processSha1Block(context, context.buffer.constData() + i);
    }

    context.buffer.clear();
    context.finalized = true;

    // Formiranje konacnog hash rezultata od 20 bajtova
    QByteArray result(20, Qt::Uninitialized);

    for (int i = 0; i < 5; ++i)
    {
        result[i * 4] = static_cast<char>((context.hash[i] >> 24) & 0xFF);

        result[i * 4 + 1] = static_cast<char>((context.hash[i] >> 16) & 0xFF);

        result[i * 4 + 2] = static_cast<char>((context.hash[i] >> 8) & 0xFF);

        result[i * 4 + 3] = static_cast<char>(context.hash[i] & 0xFF);
    }

    return result;
}

QByteArray computeSha1(const QByteArray& data)
{
    Sha1Context context;

    initializeSha1(context);
    updateSha1(context, data);

    return finalizeSha1(context);
}