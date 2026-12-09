# c-port-scanner

Scanner de ports TCP en ligne de commande écrit en C sous Linux, avec récupération basique de bannières (*banner grabbing*).

Ce projet a été développé dans le cadre de ma préparation en cybersécurité et réseaux afin de mettre en pratique la programmation socket POSIX, la gestion des entrées/sorties non-bloquantes et l'analyse de services réseau sans dépendance externe.

## Fonctionnalités

- Scan d'une plage de ports TCP sur une adresse IPv4 cible (`TCP connect scan`).
- Gestion des connexions non-bloquantes avec délai d'expiration (*timeout*) via `fcntl()` et `select()`.
- Identification des services actifs par lecture de bannière (*banner grabbing*) sur les ports ouverts (écoute passive puis envoi d'une sonde `HEAD / HTTP/1.0` si nécessaire).
- Signalement automatique des ports sensibles ou protocoles non chiffrés exposés (FTP, Telnet, HTTP, SMB, RDP).

## Architecture et choix techniques

- **Sockets non-bloquants (`O_NONBLOCK`) :** Évite que l'appel `connect()` ne bloque le programme pendant plusieurs secondes sur un port filtré par un pare-feu.
- **Multiplexage I/O (`select()`) :** Permet de surveiller l'état d'écriture du descripteur de fichier dans un intervalle de temps précis, puis de vérifier le succès effectif de la connexion via `getsockopt(..., SO_ERROR, ...)`.
- **Timeout de réception (`SO_RCVTIMEO`) :** Empêche le programme de rester en attente indéfiniment sur un service ouvert qui n'envoie pas de bannière spontanément (comme un serveur HTTP en attente d'une requête `GET`).

## Prérequis, compilation 

Sous Linux (GCC et bibliothèque standard POSIX) :

```bash
git clone https://github.com/anais-hamrani/c-port-scanner.git
cd c-port-scanner
gcc -Wall -Wextra -O2 port_scanner.c -o scanner

./scanner <adresse_ip> <port_debut> <port_fin>
```

## Exemple d'utilisation

```text
$ ./scanner 127.0.0.1 20 8080
Port 21 : OUVERT
[ALERTE] FTP : transfert en clair (non chiffré)
    -> Bannière : 220 vsFTPd 3.0.3
Port 8080 : OUVERT
    -> Bannière : HTTP/1.0 200 OK
```

## Avertissement

Cet outil a été conçu uniquement à des fins pédagogiques et d'administration système. L'utilisation de ce scanner sur des réseaux ou machines sans autorisation préalable explicite est interdite.
