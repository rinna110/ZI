#ifndef TCPSERVER_H
#define TCPSERVER_H

#include <QObject>
#include <QTcpServer>
#include <QTcpSocket>

class TcpServer : public QObject
{
    Q_OBJECT

public:
    explicit TcpServer(QObject* parent = nullptr);

    bool startServer(quint16 port);
    void stopServer();
    bool sendData(const QByteArray& data);

    qint64 bytesToWrite() const;

signals:
    void clientConnected(QTcpSocket* socket);
    void clientDisconnected();
    void dataReceived(const QByteArray& data);


private slots:
    void onNewConnection();
    void readData();
    void onClientDisconnected();


private:
    QTcpServer* server;
    QTcpSocket* clientSocket;
    QByteArray receiveBuffer;

};

#endif