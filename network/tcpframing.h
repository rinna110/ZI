#ifndef TCPFRAMING_H
#define TCPFRAMING_H

#include <QByteArray>
#include <QDataStream>
#include <QIODevice>

inline QByteArray frameData(const QByteArray& data)
{
    QByteArray packet;

    QDataStream stream(&packet, QIODevice::WriteOnly);
    stream.setByteOrder(QDataStream::BigEndian);

    stream << static_cast<quint32>(data.size());

    packet.append(data);

    return packet;
}

inline bool tryTakeFrame(QByteArray& buffer, QByteArray& data)
{
    if (buffer.size() < 4)
        return false;

    QByteArray header = buffer.left(4);

    QDataStream stream(header);
    stream.setByteOrder(QDataStream::BigEndian);

    quint32 dataSize;
    stream >> dataSize;

    if (buffer.size() < 4 + static_cast<qint64>(dataSize))
        return false;

    data = buffer.mid(4, static_cast<qsizetype>(dataSize));

    buffer.remove(0, 4 + static_cast<qsizetype>(dataSize));

    return true;
}

#endif