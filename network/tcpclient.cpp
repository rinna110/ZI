#include "tcpclient.h"
#include "tcpframing.h"

TcpClient::TcpClient(QObject* parent)
    : QObject(parent)
{
    socket = new QTcpSocket(this);

    connect(socket, &QTcpSocket::connected,this, &TcpClient::connected);

    connect(socket, &QTcpSocket::disconnected,this, &TcpClient::disconnected);

    connect(socket, &QTcpSocket::errorOccurred,this, [this](QAbstractSocket::SocketError) {
            emit errorOccurred(socket->errorString());
        });
    connect(socket, &QTcpSocket::readyRead,this, &TcpClient::readData);
}

void TcpClient::connectToHost(const QString& ip, quint16 port)
{
    socket->connectToHost(ip, port);
}

void TcpClient::disconnectFromHost()
{
    socket->disconnectFromHost();
}

bool TcpClient::sendData(const QByteArray& data)
{
    if (socket->state() != QAbstractSocket::ConnectedState)
        return false;

    QByteArray packet = frameData(data);

    return socket->write(packet) == packet.size();
}

void TcpClient::readData()
{
    receiveBuffer.append(socket->readAll());

    QByteArray data;

    while (tryTakeFrame(receiveBuffer, data))
    {
        emit dataReceived(data);
    }
}

qint64 TcpClient::bytesToWrite() const
{
    return socket->bytesToWrite();
}