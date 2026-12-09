#ifndef TCPCLIENT_H
#define TCPCLIENT_H

#include <QObject>
#include <QTcpSocket>

class TcpClient : public QObject
{
    Q_OBJECT

public:
    explicit TcpClient(QObject* parent = nullptr);

    void connectToHost(const QString& ip, quint16 port);
    void disconnectFromHost();

    bool sendData(const QByteArray& data);

    qint64 bytesToWrite() const;

signals:
    void connected();
    void disconnected();
    void errorOccurred(const QString& error);
    void dataReceived(const QByteArray& data);

private slots:
    void readData();
private:
    QTcpSocket* socket;
    QByteArray receiveBuffer;
};

#endif