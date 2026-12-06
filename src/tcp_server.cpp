#include<iostream>
#include<sys/types.h>
#include<unistd.h>
#include<sys/socket.h>
#include<netdb.h>
#include<arpa/inet.h>
#include<string>
#include<cstring>
#include<string.h>


using namespace std;

int main(){
    //create a socket 
    int listening = socket(AF_INET,SOCK_STREAM,0);
    if(listening==-1){
        cerr<<"cant crate a socket ";
        return -1;
    }
    //bind the socket to an address and port
    sockaddr_in hint ;
    hint.sin_family= AF_INET;
    hint.sin_port = htons(54001);
    inet_pton(AF_INET,"0.0.0.0",&hint.sin_addr);
    
    if(bind(listening,(sockaddr *)&hint,sizeof(hint))==-1){
        cerr<<"cant bind to ip port ";
        return -2;
    }

    //listen for incoming connections

    if(listen(listening,SOMAXCONN)==-1){
        cerr<<"cant listen ";
        return -3;
    }


    //accept a connection
    sockaddr_in client;
    socklen_t clidentSize =sizeof(client);
    char host [NI_MAXHOST];
    char svc [NI_MAXSERV];
    int clientSco = accept(listening,(sockaddr*)&client,&clidentSize);
    if(clientSco==-1){
        cerr<<"problem with client connection";
        return -4;
    }
    close(listening);
    memset(host,0,NI_MAXHOST);
    memset(svc,0,NI_MAXSERV);

    int result= getnameinfo((sockaddr*)&client,sizeof(client),host,NI_MAXHOST,svc,NI_MAXSERV,0);
    if(result){
    cout<<host<<" connected on "<<svc<<endl;
    }else{
        inet_ntop(AF_INET,&client.sin_addr,host,NI_MAXHOST);
        cout<<host<<" connected on "<<ntohs(client.sin_port)<<endl;  
    }
    
    //while riviving display msg and echo it 
    char bufffer [4096];
    while(true){
        memset(bufffer,0,4096);
        
        int bytR = recv(clientSco,bufffer,4096,0);
        if(bytR==-1){
            cerr<<"there was a connection issue"<<endl;
            break;
        }
        if(bytR==0){
            cout<<"the client disconnected"<<endl;
            break;
        }
        cout<<"Recived - "<<string(bufffer,0,bytR)<<endl;
        
        
        send(clientSco,bufffer,bytR+1,0);
    }

    //close the linsistening socket
    close(clientSco);
}