import sqlite3
import time

class Database:
    """
    Gère la persistance des données dans une base SQLite.
    """

    def __init__(self, master_password, timer, db_name="coffre_test.db"):
        self.master_password = master_password
        self.timer = timer
        self.access_granted_time = 0
        self.db_name = db_name
        self._create_table_identifiant()
        self._create_table_folder()

    def _connect(self):
        """Crée une connexion à la base de données."""
        conn = sqlite3.connect(self.db_name)
        # Activation explicite des clés étrangères pour cette connexion
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _validate_master_password(self):
        if time.time() - self.access_granted_time < self.timer:
            return True
        elif input("Entrez votre mot de passe maître : ") == self.master_password:
            self.access_granted_time = time.time()
            return True
        else:
            return False

    def _create_table_identifiant(self):
        """Initialise la table si elle n'existe pas encore."""
        # On définit la structure de la table
        requete = """
        CREATE TABLE IF NOT EXISTS identifiants (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service_name TEXT UNIQUE NOT NULL,
            service_url TEXT,
            username TEXT,
            password TEXT NOT NULL,
            id_folder INTEGER, 
            note TEXT,
            date_added DATETIME DEFAULT (DATETIME('now', 'localtime')),
            FOREIGN KEY (id_folder) REFERENCES folders (id)
        );
        """
        with self._connect() as conn:
            conn.execute(requete)

    def _create_table_folder(self):
        """Initialise la table des dossiers et crée le dossier par défaut."""
        requete_table = """
        CREATE TABLE IF NOT EXISTS folders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            description TEXT
        );
        """
        # Insertion du dossier par défaut | 'OR IGNORE' évite de lever une erreur si "Sans Dossier" existe déjà
        requete_default = """
        INSERT OR IGNORE INTO folders (name, description) 
        VALUES ('Sans Dossier', 'Dossier par défaut pour les identifiants non classés');
        """
        with self._connect() as conn:
            conn.execute(requete_table)
            conn.execute(requete_default)

    def add_folder(self, name, description=None):
        """Insère un nouveau folder dans la base."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = "INSERT INTO folders (name, description) VALUES (?, ?);"
        with self._connect() as conn:
            conn.execute(requete, (name, description))
        print(f"[OK] folder '{name}' ajouté.")

    def get_folders(self):
        """Récupère la liste de tous les dossiers."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = "SELECT id, name, description FROM folders;"
        with self._connect() as conn:
            return conn.execute(requete).fetchall()
        
    def del_folder(self, folder_name):
        """Supprime un folder et tous les identifiants associés."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = "DELETE FROM folders WHERE name = ?;"
        with self._connect() as conn:
            conn.execute(requete, (folder_name,))
        print(f"[OK] folder '{folder_name}' et ses identifiants associés ont été supprimés.")

    def del_all_folders(self):
        """Supprime tous les folders et tous les identifiants associés."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = "DELETE FROM folders;"
        with self._connect() as conn:
            conn.execute(requete)
        print("[OK] Tous les folders et leurs identifiants associés ont été supprimés.")

    def rename_folder(self, old_name, new_name):
        """Renomme un folder existant."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = "UPDATE folders SET name = ? WHERE name = ?;"
        with self._connect() as conn:
            conn.execute(requete, (new_name, old_name))
        print(f"[OK] folder '{old_name}' renommé en '{new_name}'.")
        
    def harvest_all_in_dentifiants_in_folder(self, folder_name):
        """Récupère les identifiants d'un folder spécifique."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = """
        SELECT i.id, i.service_name, i.service_url, i.username, i.password, d.name, i.note, i.date_added FROM identifiants AS i
            JOIN folders AS d ON i.id_folder = d.id
            WHERE d.name = ?;
        """
        with self._connect() as conn:
            return conn.execute(requete, (folder_name,)).fetchall()
        
    def harvest_primer_in_identifiants_in_folder(self, folder_name):
        """Récupère les identifiants d'un folder spécifique."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = """
        SELECT i.service_name, i.service_url, i.username, i.password, d.name, i.note FROM identifiants AS i
            JOIN folders AS d ON i.id_folder = d.id
            WHERE d.name = ?;
        """
        with self._connect() as conn:
            return conn.execute(requete, (folder_name,)).fetchall()

    def add_identifiant(self, service_name, service_url, username, password, folder="Sans Dossier", note="Aucune Note"):
        """Insère un nouvel identifiant chiffré dans la base."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = """
        INSERT INTO identifiants (service_name, service_url, username, password, id_folder, note) 
            VALUES (?, ?, ?, ?, (SELECT id FROM folders WHERE name = ?), ?);
        """
        with self._connect() as conn:
            conn.execute(requete, (service_name, service_url, username, password, folder, note))
        print(f"[OK] Identifiant pour {service_name} ajouté.")

    def modify_identifiant(self, identifiant_id, service_name=None, service_url=None, username=None, password=None, folder=None, note=None):
        """Modifie un identifiant existant."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        # Construction dynamique de la requête en fonction des champs à modifier
        fields = []
        values = []
        if service_name:
            fields.append("service_name = ?")
            values.append(service_name)
        if service_url:
            fields.append("service_url = ?")
            values.append(service_url)
        if username:
            fields.append("username = ?")
            values.append(username)
        if password:
            fields.append("password = ?")
            values.append(password)
        if folder:
            fields.append("id_folder = (SELECT id FROM folders WHERE name = ?)")
            values.append(folder)
        if note:
            fields.append("note = ?")
            values.append(note)
        
        if not fields:
            print("[ERREUR] Aucun champ à modifier.")
            return
        
        requete = f"UPDATE identifiants SET {', '.join(fields)} WHERE id = ?;"
        values.append(identifiant_id)
        
        with self._connect() as conn:
            conn.execute(requete, tuple(values))
        print(f"[OK] Identifiant ID {identifiant_id} modifié.")

    def harvest_all_in_all_services(self):
        """Récupère la liste de tous les services stockés."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = """
        SELECT i.id, i.service_name, i.service_url, i.username, i.password, d.name, i.note, i.date_added FROM identifiants AS i
            JOIN folders AS d ON i.id_folder = d.id;
        """
        with self._connect() as conn:
            return conn.execute(requete).fetchall()
        
    def harvest_primer_in_all_services(self):
        """Récupère la liste de tous les services stockés."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = """
        SELECT i.service_name, i.service_url, i.username, i.password, d.name, i.note FROM identifiants AS i
            JOIN folders AS d ON i.id_folder = d.id;
        """
        with self._connect() as conn:
            return conn.execute(requete).fetchall()
        
    def harvest_all_in_service(self, service_name):
        """Récupère les identifiants d'un service spécifique."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = """
        SELECT i.id, i.service_name, i.service_url, i.username, i.password, d.name, i.note, i.date_added FROM identifiants AS i
            JOIN folders AS d ON i.id_folder = d.id
            WHERE service_name = ?;
        """
        with self._connect() as conn:
            return conn.execute(requete, (service_name,)).fetchall()
        
    def harvest_primer_in_service(self, service_name):
        """Récupère les identifiants d'un service spécifique."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = """
        SELECT i.service_name, i.service_url, i.username, i.password, d.name, i.note FROM identifiants AS i
            JOIN folders AS d ON i.id_folder = d.id
            WHERE service_name = ?;
        """
        with self._connect() as conn:
            return conn.execute(requete, (service_name,)).fetchall()
        
    def del_all_services(self):
        """Supprime tous les identifiants."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = "DELETE FROM identifiants;"
        with self._connect() as conn:
            conn.execute(requete)
        print("[OK] Tous les identifiants ont été supprimés.")

    def del_service(self, service_name):
        """Supprime tous les identifiants liés à un service."""
        if not self._validate_master_password():
            print("[ERREUR] Mot de passe maître incorrect. Accès refusé.")
            return
        requete = "DELETE FROM identifiants WHERE service_name = ?;"
        with self._connect() as conn:
            conn.execute(requete, (service_name,))
        print(f"[OK] Identifiants pour {service_name} supprimés.")
