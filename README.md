# c-port-scanner

Scanner de ports TCP en ligne de commande écrit en C sous Linux, avec récupération basique de bannières (*banner grabbing*).

Ce projet a été développé dans le cadre de ma préparation en cybersécurité et réseaux afin de mettre en pratique la programmation socket POSIX, la gestion des entrées/sorties non-bloquantes et l'analyse de services réseau sans dépendance externe.

## Fonctionnalités

- Scan d'une plage de ports TCP sur une adresse IPv4 cible (`TCP connect scan`).
- Gestion de connexions non-bloquantes avec délai d'expiration (*timeout*) configurable via `fcntl()` et `select()`.
- Identification des services actifs par lecture de bannière (*banner grabbing*) sur les ports ouverts (SSH, FTP, SMTP, HTTP, etc.).
- Affichage clair des ports ouverts et de l'état de la réponse du service.

## Architecture et choix techniques

- **Sockets non-bloquants (`O_NONBLOCK`) :** Évite que l'appel `connect()` ne bloque le programme pendant plusieurs secondes sur un port filtré par un pare-feu.
- **Multiplexage I/O (`select()`) :** Permet de surveiller l'état d'écriture du descripteur de fichier dans un intervalle de temps précis, puis de vérifier le succès effectif de la connexion via `getsockopt(..., SO_ERROR, ...)`.
- **Timeout de réception (`SO_RCVTIMEO`) :** Empêche le programme de rester en attente indéfiniment sur un service ouvert qui n'envoie pas de bannière spontanément (comme un serveur HTTP en attente d'une requête `GET`).

## Prérequis, compilation & utilisation

Sous Linux (GCC et bibliothèque standard POSIX) :

```bash
git clone [https://github.com/anais-hamrani/c-port-scanner.git](https://github.com/anais-hamrani/c-port-scanner.git)
cd c-port-scanner
gcc -Wall -Wextra -O2 port_scanner.c -o scanner

./scanner <adresse_ip> <port_debut> <port_fin>

$ ./scanner 127.0.0.1 20 85
Scanning 127.0.0.1 (ports 20 to 85)...

[OPEN] Port 22/tcp  | Banner: SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
[OPEN] Port 80/tcp  | Banner: (no spontaneous banner)

Scan completed.
