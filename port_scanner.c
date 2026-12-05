#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdlib.h>
#include <fcntl.h>
#include <sys/select.h>


void check_sensitive_port(int port){
    switch(port){
                case 21: 
                 printf("[ALERTE] FTP : transfert en clair (non chiffré)\n");
                 break ;

                case 23:
                 printf("[ALERTE] Telnet : administration à distance non chiffrée\n");
                 break ;

                case 80:
                 printf("[INFO] HTTP : trafic web non chiffré\n") ;
                 break ;

                case 445:
                 printf("[ALERTE] SMB : partage de fichiers Windows (cible fréquente)\n") ;
                 break ;

                case 3389:
                 printf("[ALERTE] RDP : bureau à distance exposé\n")  ;
                 break ;

                default :
                 break ;
              }
}

void grab_banner(int client_fd, struct timeval tv, int flags){

              fcntl(client_fd, F_SETFL, flags) ; // remettre le mode bloquant

              tv.tv_sec = 1;
              tv.tv_usec = 0;
              setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) ;

              //afficher la banniere
              char banner[1024] = {0};

              int bytes = recv(client_fd, banner, sizeof(banner) - 1, 0) ;
              if(bytes <= 0){
                 //envoyer un message pr les applications qui attendent le premier pas
                send(client_fd, "HEAD / HTTP/1.0\r\n\r\n", 19, 0); // 19 octets du  message envoye
                bytes = recv(client_fd, banner, sizeof(banner) - 1, 0) ;
              }
            

              if(bytes > 0){
                printf("    -> Bannière : %s\n ", banner);
              }
}

int scan_port(char *ip, int port){
   
    int client_fd;
    struct sockaddr_in serv_addr;

    if ((client_fd = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        printf("Erreur de creation de socket\n");
        return -1;
    }

    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(port);

    // adresse IP
    if (inet_pton(AF_INET, ip, &serv_addr.sin_addr) <= 0) {
       fprintf(stderr, "Adresse IP invalide : %s\n", ip);
       close(client_fd);
       return -1;
    }

    int flags = fcntl(client_fd, F_GETFL, 0);
    fcntl(client_fd, F_SETFL, flags | O_NONBLOCK) ; // le prog ne va plus bloquer sur connect(..)

    connect(client_fd, (struct sockaddr*)&serv_addr,sizeof(serv_addr)) ;
       

    fd_set fdset;
    FD_ZERO(&fdset);
    FD_SET(client_fd, &fdset) ;

    struct timeval tv ;
    tv.tv_sec = 0 ;
    tv.tv_usec = 500000 ;
    int res = select(client_fd + 1, NULL, &fdset, NULL, &tv);
    // select reveille le programme quand il y'a une reponse, meme si le port est ferme

    if(res > 0){
        int so_error;
        socklen_t len = sizeof(so_error) ;

        //on lit le code erreur cache a l'interieur du socket
        getsockopt(client_fd, SOL_SOCKET, SO_ERROR, &so_error, &len);

        if(so_error == 0){ 
              printf("Port %d : OUVERT\n", port) ; // on a eu un SYN-ACK


              // sensitive ports
              check_sensitive_port(port) ;

              // Grab Banner
              grab_banner(client_fd, tv, flags) ;
        }

    }

    close(client_fd) ;

    return 0 ;

}


int main(int argc, char *argv[]){
    if (argc != 4){
        fprintf(stderr, "Usage: ./scanner <IP> <port_debut> <port_fin>\n") ;
        exit(1) ;
    }

   char *ip = argv[1] ;
   int start_port = atoi(argv[2]) ;
   int end_port = atoi(argv[3]) ;

   for(int port = start_port ; port <= end_port ; port++ ){
    scan_port(ip, port) ;
   }
}

