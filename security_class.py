import hashlib

class GestionnaireChiffrement:
    """
    Classe gérant le chiffrement et le déchiffrement des données.
    Utilise le hachage SHA-256 pour la dérivation de clés et le XOR pour le chiffrement.
    """

    def __init__(self, mdp_maitre, block_size=128):
        self.mdp_maitre = mdp_maitre
        self.block_size = block_size  # Taille standard pour la compatibilité (128 bits)
        self.t_block_octets = block_size // 8

    # --- MÉTHODES DE CONVERSION ---

    def convert_txt_to_bin(self, txt):
        """Transforme du texte (UTF-8) en une chaîne de 0 et 1."""
        # .encode('utf-8') transforme le texte en octets (indispensable pour les accents)
        # format(b, '08b') force chaque octet sur exactement 8 bits (ex: 65 -> 01000001)
        return ''.join(format(b, '08b') for b in txt.encode('utf-8'))

    def convert_bin_to_txt(self, bin_str):
        """Transforme une chaîne de 0 et 1 en texte lisible."""
        octets = bytearray()
        # On avance de 8 en 8 pour reconstruire les octets originaux
        for i in range(0, (len(bin_str) // 8) * 8, 8):
            octets.append(int(bin_str[i:i+8], 2))
        # errors='ignore' évite les crashs si un bit est mal déchiffré
        # .rstrip('\x00') supprime les octets nuls ajoutés par le padding (ljust)
        return octets.decode('utf-8', errors='ignore').rstrip('\x00')

    def convert_bin_to_hex(self, bin_str):
        """Convertit le binaire en Hexadécimal pour un stockage propre en base de données."""
        n = int(bin_str, 2)
        # On calcule le nombre d'octets pour ne pas perdre les zéros au début (padding interne)
        length = (len(bin_str) + 7) // 8
        return n.to_bytes(length, byteorder='big').hex()

    def convert_hex_to_bin(self, hex_str):
        """Transforme l'Hexadécimal de la base de données en chaîne de bits 0/1."""
        # bytes.fromhex transforme '4a' en l'octet correspondant
        # format(b, '08b') garantit que chaque paire hexa donne bien 8 bits
        return ''.join(format(b, '08b') for b in bytes.fromhex(hex_str))

    # --- MÉTHODES DE LOGIQUE ---

    def _hacher_pour_cle(self, graine):
        """Crée une empreinte numérique unique de 128 bits à partir d'une chaîne."""
        # hashlib.sha256 est déterministe : même entrée = même sortie TOUJOURS.
        # [:16] : on prend les 16 premiers octets (16 * 8 = 128 bits) pour correspondre à block_size
        return hashlib.sha256(graine.encode()).digest()[:16]

    def block_slicing(self, mess):
        """Découpe le message binaire en blocs de 128 bits."""
        blocks = []
        for i in range(0, len(mess), self.block_size):
            block = mess[i:i + self.block_size]
            # Si le message n'est pas un multiple de 128, on complète avec des 0 à DROITE.
            # On utilise ljust (gauche) pour ne pas décaler les bits existants.
            if len(block) < self.block_size:
                block = block.ljust(self.block_size, '0')
            blocks.append(block)
        return blocks

    def gen_sous_cles(self, nb_blocks):
        """Génère une clé différente pour chaque bloc, mais fixe pour un index donné."""
        sous_cles = []
        for i in range(nb_blocks):
            # On combine le mot de passe maître avec l'index du bloc (ex: "MonMdp_0", "MonMdp_1")
            # Cela garantit que chaque bloc a son propre "bouclier" XOR.
            graine = f"{self.mdp_maitre}_{i}"
            cle_octets = self._hacher_pour_cle(graine)
            # On transforme l'empreinte hashée en chaîne de 0 et 1
            cle_bin = ''.join(format(b, '08b') for b in cle_octets)
            sous_cles.append(cle_bin)
        return sous_cles

    def xor_blocks(self, block_bin, sous_cle_bin):
        """Applique l'opération XOR (Ou exclusif) entre les données et la clé."""
        # Le XOR est la base du chiffrement symétrique : 
        # Message ^ Clé = Chiffré  |  Chiffré ^ Clé = Message
        valeur_bloc = int(block_bin, 2)
        valeur_cle = int(sous_cle_bin, 2)
        resultat = valeur_bloc ^ valeur_cle
        # format(..., f'0{self.block_size}b') : force le résultat à rester sur 128 bits
        return format(resultat, f'0{self.block_size}b')

    # --- MÉTHODES PRINCIPALES ---

    def encrypt(self, mess):
        """Procédure complète de chiffrement."""
        mess_bin = self.convert_txt_to_bin(mess)
        mess_blocks = self.block_slicing(mess_bin)
        sous_cles = self.gen_sous_cles(len(mess_blocks))

        mess_chiffre_bin = ''
        for i in range(len(mess_blocks)):
            mess_chiffre_bin += self.xor_blocks(mess_blocks[i], sous_cles[i])
        return self.convert_bin_to_hex(mess_chiffre_bin)

    def decrypt(self, mess_chiffre_hex):
        """Procédure complète de déchiffrement."""
        mess_chiffre_bin = self.convert_hex_to_bin(mess_chiffre_hex)
        mess_blocks = self.block_slicing(mess_chiffre_bin)
        sous_cles = self.gen_sous_cles(len(mess_blocks))

        mess_dechiffre_bin = ''
        for i in range(len(mess_blocks)):
            # Le XOR est identique au chiffrement
            mess_dechiffre_bin += self.xor_blocks(mess_blocks[i], sous_cles[i])
        return self.convert_bin_to_txt(mess_dechiffre_bin)
    

# --- BLOC DE TEST DÉTAILLÉ ---
if __name__ == "__main__":
    # 1. Initialisation
    print("=== TEST DU GESTIONNAIRE DE CHIFFREMENT ===")
    mdp_maitre = "Admin123!"
    gestionnaire = GestionnaireChiffrement(mdp_maitre)
    
    texte_original = "Killi123!"
    print(f"[1] Texte original : {texte_original}")

    # 2. Conversion en binaire (Préparation)
    bin_initial = gestionnaire.convert_txt_to_bin(texte_original)
    print(f"[2] Passage en binaire (UTF-8) : {bin_initial}")

    # 3. Découpage et Padding
    blocs = gestionnaire.block_slicing(bin_initial)
    print(f"[3] Découpage en blocs (128 bits) :")
    for i, b in enumerate(blocs):
        print(f"    -> Bloc {i} : {b} (Taille: {len(b)})")

    # 4. Génération des clés
    cles = gestionnaire.gen_sous_cles(len(blocs))
    print(f"[4] Sous-clés générées (SHA-256) :")
    for i, c in enumerate(cles):
        print(f"    -> Clé {i}  : {c[:30]}...") # On n'affiche que le début pour la lisibilité

    # 5. Chiffrement (XOR + HEX)
    # On utilise la méthode encrypt qui englobe tout
    hexa_chiffre = gestionnaire.encrypt(texte_original)
    print(f"[5] Résultat chiffré stocké (HEX) : {hexa_chiffre}")

    print("\n--- PHASE DE DÉCHIFFREMENT ---")

    # 6. Retour au binaire
    bin_recupere = gestionnaire.convert_hex_to_bin(hexa_chiffre)
    print(f"[6] Retour de l'HEX vers Binaire : {bin_recupere}")

    # 7. Déchiffrement final
    texte_final = gestionnaire.decrypt(hexa_chiffre)
    print(f"[7] Texte après déchiffrement et nettoyage : {texte_final}")

    # 8. Vérification d'intégrité
    if texte_original == texte_final:
        print("\n[SUCCÈS] Le message a été retrouvé parfaitement.")
    else:
        print("\n[ERREUR] Le message déchiffré ne correspond pas !")