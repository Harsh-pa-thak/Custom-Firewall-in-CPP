#include<iostream>
#include<unistd.h>
#include<sys/socket.h>
#include<arpa/inet.h>
#include<string.h>
using namespace std;

int main(int argc , char * argv[]){
    if(argc != 4){
        cerr << "Usage: " << argv[0] << " <peer_ip> <port>" << endl;
        exit(1);
    }
    //get some info of reciver 
    const char * peer_ip = argv[1];
    int peerPort = atoi(argv[2]);
    const char * msg = argv[3];
    struct sockaddr_in peerAddr= {.sin_family = AF_INET, .sin_port = htons(peerPort)};
    if(inet_pton(AF_INET, peer_ip, &peerAddr.sin_addr) <= 0){
        cerr << "Error: Failed to convert IP address" << endl;
        exit(1);
    }

    //create socket

    int udpSocket = socket(AF_INET, SOCK_DGRAM, 0);
    if(udpSocket < 0){
        cerr << "Error: Failed to create socket" << endl;
        exit(1);
    }


    //send message
    int k = sendto(udpSocket,msg,strlen(msg)+1,0,(struct sockaddr*)&peerAddr,sizeof(peerAddr));
    if(k < 0){
        cerr << "Error: Failed to send message" << endl;
        exit(1);
    }

    //close connection
    close(udpSocket);
    printf("Message sent to %s:%d\n", peer_ip, peerPort);
    printf("Message: %s\n", msg);
    return 0;
    

}
