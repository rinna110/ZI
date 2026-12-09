#include "rc6.h"

#include <algorithm>
#include <cstdint>
#include <vector>

#include <qrandom.h>

// Konstante standardnog RC6 algoritma
const uint32_t P32 = 0xB7E15163;
const uint32_t Q32 = 0x9E3779B9;

// Kružno pomeranje bitova ulevo
uint32_t rotateLeft(uint32_t value, uint32_t amount)
{
    amount &= 31;

    if (amount == 0)
        return value;

    return (value << amount) | (value >> (32 - amount));
}

// Generisanje 44 podkljuca
bool generateRc6Key(const QByteArray& key, Rc6Key& rc6Key)
{
    rc6Key.roundKeys.clear();
    rc6Key.valid = false;

    int keyLength = key.size();

    // Koristimo RC6-32/20/16, pa kljuc mora imati tacno 16 bajtova
    if (keyLength != 16)
        return false;

    // Broj 32-bitnih reci glavnog kljuca
    int c = (keyLength + 3) / 4;

    std::vector<uint32_t> L(c, 0);

    // Pretvaranje bajtova kljuca u 32-bitne reci
    for (int i = 0; i < keyLength; i++)
    {
        uint32_t byte = static_cast<unsigned char>(key[i]);

        L[i / 4] |= byte << (8 * (i % 4));
    }

    // Inicijalizacija niza podkljuca
    const int rounds = 20;
    const int keyCount = 2 * rounds + 4;

    rc6Key.roundKeys.resize(keyCount);

    rc6Key.roundKeys[0] = P32;

    for (int i = 1; i < keyCount; i++)
    {
        rc6Key.roundKeys[i] =
            rc6Key.roundKeys[i - 1] + Q32;
    }

    // Mesanje glavnog kljuca i podkljuceva
    uint32_t A = 0;
    uint32_t B = 0;

    int i = 0;
    int j = 0;

    int iterations = 3 * std::max(c, keyCount);

    for (int k = 0; k < iterations; k++)
    {
        A = rc6Key.roundKeys[i] =
            rotateLeft(rc6Key.roundKeys[i] + A + B, 3);

        B = L[j] =
            rotateLeft(L[j] + A + B, A + B);

        i = (i + 1) % keyCount;
        j = (j + 1) % c;
    }

    rc6Key.valid = true;

    return true;
}

uint32_t rotateRight(uint32_t value, uint32_t amount)
{
    amount &= 31;

    if (amount == 0)
        return value;

    return (value >> amount) | (value << (32 - amount));
}

QByteArray encryptRc6Block(const QByteArray& block, const Rc6Key& key)
{
    if (block.size() != 16 || !key.valid)
        return QByteArray();

    uint32_t A = 0;
    uint32_t B = 0;
    uint32_t C = 0;
    uint32_t D = 0;

    // Ucitavanje bloka u cetiri 32-bitne reci
    for (int i = 0; i < 4; i++)
    {
        uint32_t word = 0;

        for (int j = 0; j < 4; j++)
        {
            uint32_t byte = static_cast<unsigned char>(block[i * 4 + j]);
            word |= byte << (8 * j);
        }

        if (i == 0) A = word;
        if (i == 1) B = word;
        if (i == 2) C = word;
        if (i == 3) D = word;
    }

    // Pocetne operacije
    B += key.roundKeys[0];
    D += key.roundKeys[1];

    // 20 rundi RC6 algoritma
    for (int i = 1; i <= 20; i++)
    {
        uint32_t t = rotateLeft(B * (2 * B + 1), 5);
        uint32_t u = rotateLeft(D * (2 * D + 1), 5);

        uint32_t temp = rotateLeft(A ^ t, u);
        temp += key.roundKeys[2 * i];

        uint32_t temp2 = rotateLeft(C ^ u, t);
        temp2 += key.roundKeys[2 * i + 1];

        A = B;
        B = temp2;
        C = D;
        D = temp;
    }

    // Zavrsne operacije
    A += key.roundKeys[42];
    C += key.roundKeys[43];

    // Pakovanje rezultata u 16 bajtova
    QByteArray result(16, '\0');

    uint32_t words[4] = { A, B, C, D };

    for (int i = 0; i < 4; i++)
    {
        for (int j = 0; j < 4; j++)
        {
            result[i * 4 + j] =
                static_cast<char>((words[i] >> (8 * j)) & 0xFF);
        }
    }

    return result;
}

QByteArray decryptRc6Block(const QByteArray& block, const Rc6Key& key)
{
    if (block.size() != 16 || !key.valid || key.roundKeys.size() != 44)
        return QByteArray();

    uint32_t A = 0;
    uint32_t B = 0;
    uint32_t C = 0;
    uint32_t D = 0;

    // Ucitavanje bloka u cetiri 32-bitne reci
    for (int i = 0; i < 4; i++)
    {
        uint32_t word = 0;

        for (int j = 0; j < 4; j++)
        {
            uint32_t byte =
                static_cast<unsigned char>(block[i * 4 + j]);

            word |= byte << (8 * j);
        }

        if (i == 0) A = word;
        if (i == 1) B = word;
        if (i == 2) C = word;
        if (i == 3) D = word;
    }

    A -= key.roundKeys[42];
    C -= key.roundKeys[43];


    // 20 rundi dešifrovanja, obrnutim redosledom
    for (int i = 20; i >= 1; i--)
    {
        uint32_t tempA = A;
        uint32_t tempC = C;

        uint32_t t = rotateLeft(tempA * (2 * tempA + 1), 5);
        uint32_t u = rotateLeft(tempC * (2 * tempC + 1), 5);

        uint32_t oldA =
            rotateRight(D - key.roundKeys[2 * i], u) ^ t;

        uint32_t oldC =
            rotateRight(B - key.roundKeys[2 * i + 1], t) ^ u;

        D = tempC;
        C = oldC;
        B = tempA;
        A = oldA;
    }

    // Ponistavanje pocetnih operacija
    D -= key.roundKeys[1];
    B -= key.roundKeys[0];

    // Pakovanje rezultata u 16 bajtova
    QByteArray result(16, '\0');

    uint32_t words[4] = { A, B, C, D };

    for (int i = 0; i < 4; i++)
    {
        for (int j = 0; j < 4; j++)
        {
            result[i * 4 + j] = static_cast<char>((words[i] >> (8 * j)) & 0xFF);
        }
    }

    return result;
}

bool processRc6OFB(const QByteArray& input,const Rc6Key& key,const QByteArray& iv,QByteArray& output)
{
    output.clear();

    // Provera kljuca i pocetne vrednosti
    if (!key.valid ||
        key.roundKeys.size() != 44 ||
        iv.size() != 16)
    {
        return false;
    }

    // Prazan ulaz je dozvoljen
    if (input.isEmpty())
        return true;

    output.resize(input.size());

    // Pocetna vrednost
    QByteArray feedback = iv;

    // Obrada podataka u blokovima od najvise 16 bajtova
    for (qsizetype i = 0; i < input.size(); i += 16)
    {
        // Generisanje niza za sifrovanje
        QByteArray streamBlock = encryptRc6Block(feedback, key);

        if (streamBlock.size() != 16)
        {
            output.clear();
            return false;
        }

        // Sledeci blok koristi prethodni rezultat
        feedback = streamBlock;

        // Broj bajtova koji se obradjuju u ovom koraku
        qsizetype blockSize =
            std::min(static_cast<qsizetype>(16), input.size() - i);

        // XOR operacija
        for (qsizetype j = 0; j < blockSize; j++)
        {
            unsigned char inputByte =
                static_cast<unsigned char>(input[i + j]);

            unsigned char streamByte =
                static_cast<unsigned char>(streamBlock[j]);

            output[i + j] =
                static_cast<char>(inputByte ^ streamByte);
        }
    }

    return true;
}


// Inicijalizacija RC6-OFB stanja
bool initializeRc6OFB(Rc6OFBState& state, const QByteArray& iv)
{
    if (iv.size() != 16)
        return false;

    state.feedback = iv;
    state.streamBlock.clear();
    state.streamOffset = 16;

    return true;
}

// Obrada jednog dela podataka uz cuvanje stanja
bool processRc6OFBChunk(
    const QByteArray& input,
    const Rc6Key& key,
    Rc6OFBState& state,
    QByteArray& output
)
{
    output.clear();

    // Provera kljuca i stanja
    if (!key.valid ||
        key.roundKeys.size() != 44 ||
        state.feedback.size() != 16 ||
        state.streamOffset < 0 ||
        state.streamOffset > 16)
    {
        return false;
    }

    output.resize(input.size());

    // Obrada podataka bajt po bajt
    for (qsizetype i = 0; i < input.size(); ++i)
    {
        // Ako je prethodni blok potrosen, generisemo novi
        if (state.streamOffset == 16)
        {
            state.streamBlock = encryptRc6Block(state.feedback, key);

            if (state.streamBlock.size() != 16)
            {
                output.clear();
                return false;
            }

            // Sledeci feedback je upravo generisani blok
            state.feedback = state.streamBlock;

            state.streamOffset = 0;
        }

        unsigned char inputByte = static_cast<unsigned char>(input[i]);

        unsigned char streamByte = static_cast<unsigned char>(state.streamBlock[state.streamOffset]);

        // XOR operacija
        output[i] = static_cast<char>(inputByte ^ streamByte);

        state.streamOffset++;
    }

    return true;
}

void generateRc6IV(QByteArray& iv)
{
    iv.resize(16);

    for (int i = 0; i < 16; i += 4)
    {
        quint32 randomValue =QRandomGenerator::system()->generate();

        for (int j = 0; j < 4; j++)
        {
            iv[i + j] =static_cast<char>((randomValue >> (8 * j)) & 0xFF);
        }
    }
}