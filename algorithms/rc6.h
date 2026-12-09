#ifndef RC6_H
#define RC6_H

#include <QByteArray>
#include <vector>
#include <cstdint>

// Cuvanje podkljuceva generisanih iz glavnog kljuca
struct Rc6Key
{
    std::vector<uint32_t> roundKeys;
    bool valid = false;
};

// Stanje RC6-OFB algoritma tokom obrade podataka
struct Rc6OFBState
{
    QByteArray feedback;
    QByteArray streamBlock;

    // Pozicija sledeceg bajta u trenutnom bloku
    qsizetype streamOffset = 16;
};

// Generisanje podkljuceva na osnovu glavnog kljuca
bool generateRc6Key(const QByteArray& key, Rc6Key& rc6Key);

// Sifrovanje jednog bloka od 16 bajtova
QByteArray encryptRc6Block(const QByteArray& block, const Rc6Key& key);

// Desifrovanje jednog bloka od 16 bajtova
QByteArray decryptRc6Block(const QByteArray& block, const Rc6Key& key);

// Sifrovanje i desifrovanje podataka u OFB rezimu
bool processRc6OFB(const QByteArray& input,const Rc6Key& key,const QByteArray& iv,QByteArray& output);

// Inicijalizacija RC6-OFB stanja
bool initializeRc6OFB(Rc6OFBState& state, const QByteArray& iv);

// Obrada jednog dela podataka uz cuvanje stanja
bool processRc6OFBChunk(
    const QByteArray& input,
    const Rc6Key& key,
    Rc6OFBState& state,
    QByteArray& output
);

void generateRc6IV(QByteArray& iv);

#endif