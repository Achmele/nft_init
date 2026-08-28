je voulais utiliser nftable de manière dynamique sans dépendre de la couche et de l'abstraction de ufw.. mais retenir la syntaxe de nft est vraiment compliqué.. voilà donc nft_init pour gérer le pare-feu directement.. par défaut.. le port 22 est autorisé pour conserver la connexion ssh actuelle.. tout le reste est deny ;

les sh "cf-lock et cf-unlock" sont utilisés pour combler le trou de sécurité classique qui consiste à contourner le nom de domaine Cloudflare pour contacter directement le serveur en utilisant son IP dans le cas où cette dernière a déjà fuité.

ne pas utiliser en parallèle avec ufw pour éviter un bordel logique dans les règles de filtrage de paquets ;

malgré nft_init.. ufw me manque énormément
