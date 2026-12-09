#include "tcpserver.h"
#include "tcpframing.h"

TcpServer::TcpServer(QObject* parent)
    : QObject(parent), clientSocket(nullptr)
{
    server = new QTcpServer(this);

    connect(server, &QTcpServer::newConnection,this, &TcpServer::onNewConnection);
}

bool TcpServer::startServer(quint16 port)
{
    return server->listen(QHostAddress::Any, port);
}

void TcpServer::stopServer()
{
    server->close();
}

void TcpServer::onNewConnection()
{
    while (server->hasPendingConnections())
    {
        QTcpSocket* socket = server->nextPendingConnection();

        if (!socket)
            continue;

        if (clientSocket)
        {
            socket->disconnectFromHost();
            socket->deleteLater();
            continue;
        }

        clientSocket = socket;

        connect(clientSocket, &QTcpSocket::readyRead,this, &TcpServer::readData);

        connect(clientSocket, &QTcpSocket::disconnected,this, &TcpServer::onClientDisconnected);

        emit clientConnected(clientSocket);
    }
}

void TcpServer::readData()
{
    if (!clientSocket)
        return;

    receiveBuffer.append(clientSocket->readAll());

    QByteArray data;

    while (tryTakeFrame(receiveBuffer, data))
    {
        emit dataReceived(data);
    }
}

void TcpServer::onClientDisconnected()
{
    if (clientSocket)
    {
        clientSocket->deleteLater();
        clientSocket = nullptr;
    }

    emit clientDisconnected();
}

bool TcpServer::sendData(const QByteArray& data)
{
    if (!clientSocket ||
        clientSocket->state() != QAbstractSocket::ConnectedState)
        return false;

    QByteArray packet = frameData(data);

    return clientSocket->write(packet) == packet.size();
}

qint64 TcpServer::bytesToWrite() const
{
    if (!clientSocket)
        return 0;

    return clientSocket->bytesToWrite();
}