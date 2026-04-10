import security_class
import database

# 1. Initialisation
mdp_secret = "singe"
gestionnaire = security_class.GestionnaireChiffrement(mdp_secret)
db = database.Database(mdp_secret, 60) 

db.del_all() 

# 2. Ajout d'un dossier (Nécessaire car la clé étrangère cherche un nom de dossier)
db.add_folder("Comptes Google")

# 3. Ajout d'un mot de passe
service_nom = "Google"
service_url = "https://www.google.com"
user_email = "killian.lh@test.fr"
vrai_mdp = "Test@5898"

user_chiffre = gestionnaire.encrypt(user_email)
mdp_chiffre = gestionnaire.encrypt(vrai_mdp)

# On passe "Streaming" comme nom de dossier
db.add_identifiant(service_nom, service_url, user_chiffre, mdp_chiffre, "Comptes Google")
db.add_identifiant("Exemple", "https://www.exemple.com", user_chiffre, mdp_chiffre)

# 4. Récupération et Déchiffrement
print("\n--- Vos Mots de Passe ---")
# Utilisation de la bonne méthode de récolte
donnees = db.harvest_all_in_all_services()
#print(f"[DEBUG] Données brutes récupérées : {donnees}")  # Affiche les données telles qu'elles sont dans la base
folder_list = db.get_folders()  # Récupère la liste des dossiers pour faire le lien avec les identifiants
folder_dict = {f[0]: f[1] for f in folder_list}

for row in donnees:
    # row contient : (id, service_name, service_url, username, password, folder_name, note, date_added)
    id_db, s_name, s_url, u_hex, p_hex, f_name, note, dt = row
    
    user_txt = gestionnaire.decrypt(u_hex)
    password_txt = gestionnaire.decrypt(p_hex)

    print(f"[{f_name}] Service: {s_name} | User: {user_txt} | MDP: {password_txt} | Note: {note} | Ajouté le: {dt}")

print("\n--- Identifiants par dossier ---")
for folder_id, folder_name in folder_dict.items():
    print(f"\n[{folder_name}]:")
    identifiants = db.harvest_all_in_dentifiants_in_folder(folder_name)
    for row in identifiants:
        id_db, s_name, s_url, u_hex, p_hex, f_name, note, dt = row
        user_txt = gestionnaire.decrypt(u_hex)
        password_txt = gestionnaire.decrypt(p_hex)
        print(f"  - {s_name}: {user_txt} | {password_txt}")