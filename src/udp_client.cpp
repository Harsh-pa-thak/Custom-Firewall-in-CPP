
#include<iostream>
#include<unistd.h>
#include<sys/socket.h>
#include<arpa/inet.h>
#include<string.h>
#include<stdlib.h>

using namespace std;

int main(int argc, char *argv[]) {

    if(argc != 2) {
        cerr << "Usage: " << argv[0] << " <port>" << endl;
        exit(1);
    }

    // UDP receiver socket
    int port = atoi(argv[1]);
    int udpRxSocket = socket(AF_INET, SOCK_DGRAM, 0);

    if(udpRxSocket < 0) {
        cerr << "Error: Failed to create socket" << endl;
        exit(1);
    }

    struct sockaddr_in peerAddr{};
    struct sockaddr_in myAddr{};

    myAddr.sin_family = AF_INET;
    myAddr.sin_port = htons(port);
    myAddr.sin_addr.s_addr = INADDR_ANY;

    char buffer[4096];

    // Bind socket to port
    int bindu = bind(
        udpRxSocket,
        (struct sockaddr*)&myAddr,
        sizeof(myAddr)
    );

    if(bindu < 0) {
        cerr << "Error: Failed to bind socket" << endl;
        close(udpRxSocket);
        exit(1);
    }

    cout << "Listening on port " << port << endl;

    // Receive message
    socklen_t peerLen = sizeof(peerAddr);

    ssize_t bytesReceived = recvfrom(
        udpRxSocket,
        buffer,
        sizeof(buffer) - 1,
        0,
        (struct sockaddr*)&peerAddr,
        &peerLen
    );

    if(bytesReceived < 0) {
        cerr << "Error: Failed to receive message" << endl;
        close(udpRxSocket);
        exit(1);
    }

    // Print message
    buffer[bytesReceived] = '\0';

    cout << "Received message: " << buffer << endl;
    cout << "From: " << inet_ntoa(peerAddr.sin_addr)
         << ":" << ntohs(peerAddr.sin_port) << endl;

    // Close socket
    close(udpRxSocket);

    return 0;
}
