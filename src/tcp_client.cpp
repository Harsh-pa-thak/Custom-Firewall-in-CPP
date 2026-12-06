#include<iostream>
#include<sys/types.h>
#include<unistd.h>
#include<sys/socket.h>
#include<netdb.h>
#include<arpa/inet.h>
#include<string>
#include<cstring>

using namespace std;

int main(){

    // Create a socket
    int sock = socket(AF_INET, SOCK_STREAM, 0);

    if(sock == -1){
        cerr << "Can't create a socket" << endl;
        return -1;
    }

    // Specify the server address and port
    sockaddr_in hint{};
    hint.sin_family = AF_INET;
    hint.sin_port = htons(54001);

    inet_pton(AF_INET, "127.0.0.1", &hint.sin_addr);

    // Connect to the server
    int connResult = connect(
        sock, (sockaddr*)&hint, sizeof(hint)
    );

    if(connResult == -1){
        cerr << "Can't connect to server" << endl;
        close(sock);
        return -2;
    }

    cout << "Connected to server" << endl;

    char bufffer[4096];
    string userInput;

    // Send and receive messages
    while(true){

        cout << "> ";

        if(!getline(cin, userInput))
            break;

        if(userInput == "exit")
            break;

        if(userInput.empty())
            continue;

        // Send message to server
        int sendResult = send(
            sock, userInput.c_str(), userInput.size(), 0
        );

        if(sendResult == -1){
            cerr << "Could not send message" << endl;
            break;
        }

        // Receive response from server
        memset(bufffer, 0, 4096);

        int bytR = recv(sock, bufffer, 4096, 0);

        if(bytR == -1){
            cerr << "Connection issue" << endl;
            break;
        }

        if(bytR == 0){
            cout << "Server disconnected" << endl;
            break;
        }

        cout << "SERVER> "
             << string(bufffer, 0, bytR) << endl;
    }

    // Close the socket
    close(sock);

    return 0;
}