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

// Generisanje podkljuceva na osnovu glavnog kljuca
bool generateRc6Key(const QByteArray& key, Rc6Key& rc6Key);

// Sifrovanje jednog bloka od 16 bajtova
QByteArray encryptRc6Block(const QByteArray& block, const Rc6Key& key);

// Desifrovanje jednog bloka od 16 bajtova
QByteArray decryptRc6Block(const QByteArray& block, const Rc6Key& key);

// Sifrovanje i desifrovanje podataka u OFB rezimu
bool processRc6OFB(const QByteArray& input,const Rc6Key& key,const QByteArray& iv,QByteArray& output);

void generateRc6IV(QByteArray& iv);

#endif