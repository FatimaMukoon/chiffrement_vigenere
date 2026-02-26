# Sorbonne Université 3I024 2024-2025
# TME 2 : Cryptanalyse du chiffre de Vigenere
#
# Etudiant.e 1 : Mukoon Fatima 21306344
# Etudiant.e 2 : NOM ET NUMERO D'ETUDIANT

import sys, getopt, string, math

# Alphabet français
alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Fréquence moyenne des lettres en français
# À modifier
freq_FR = [1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]

def frequence(filename):
    """ lit un fichier texte (majuscule), compte les lettres A à Z et calcule leurs fréquences.
    Le résultat est stocké dans la varible globale freq_FR."""

    global freq_FR

    # dictionnaire pour compter les occurrences de chaque lettre
    Occurrences = {c: 0 for c in alphabet}

    # nombre total de lettres comptées
    length = 0

    # ouverture du fichier texte
    with open(filename, "r") as f:
        text = f.read()
    
    # parcours du texte caractère par caractère
    for c in text:
        # on ne garde que les lettres A..Z
        if c in Occurrences:
            Occurrences[c] += 1
            length += 1

    # calcul des fréquences
    # on parcourt l'alphabet dans l'ordre
    i = 0
    for c in alphabet:
        if length != 0:
            # fréquence = nombre d'occurrences / nombre total de lettres
            freq_FR[i] = Occurrences[c] / length
        else:
            # cas où le texte est vide
            freq_FR[i] = 0.0
        i += 1

# Chiffrement César
def chiffre_cesar(txt, key):
    """
    Chiffre un message txt avec le chiffrement de César. 
    txt : chaine de caractère (A à Z)
    key : le décalage en entier
    """
    encrypted_msg = ""
    for c in txt:
        if c in alphabet:
            # on récupère la position de la lettre
            pos = ord(c) - ord('A')
            # on applique le décalage modulo 26
            encrypted_pos = (pos+key) % 26
            # on reconvertit le nombre en lettre
            encrypted_msg += chr(ord('A') + encrypted_pos)

    return encrypted_msg

# Déchiffrement César
def dechiffre_cesar(txt, key):
    """
    Déchiffre un message txt chiffré avec César
    On applique le décalage inverse
    """
    return chiffre_cesar(txt, -key)

# Chiffrement Vigenere
def chiffre_vigenere(txt, key):
    """
    Chiffre un message txt avec le chiffrement de Vigenere
    txt : chaîne de caractères (A à Z)
    key : liste d'entiers (clé de Vigenere)
    """

    encrypted_msg = ""
    n = len(key) #longueur de la clé

    for i in range(len(txt)):
        c = txt[i]
        # on récupère la position de la lettre
        pos = ord(c) - ord('A')
        # décalage donné par la clé (on répète la clé)
        decalage = key[i % n]
        encrypted_pos = (pos + decalage) % 26
        encrypted_msg += chr(ord('A') + encrypted_pos)
    return encrypted_msg

# Déchiffrement Vigenere
def dechiffre_vigenere(txt, key):
    """
    Déchiffre un message chiffré avec Vigenere.
    txt : chaîne de caractères (A à Z)
    key : liste d'entiers (clé de Vigenere)
    """
    encrypted_msg = ""
    n = len(key)
    for i in range(len(txt)):
        c = txt[i]
        # on récupère la position de la lettre
        pos = ord(c) - ord('A')
        # décalage donné par la clé (on répète la clé)
        decalage = key[i % n]
        # on enlève le décalage
        encrypted_pos = (pos - decalage) % 26
        encrypted_msg += chr(ord('A') + encrypted_pos)
    return encrypted_msg

# Analyse de fréquences
# Analyse de fréquences
def freq(txt):
    """
    Fonction qui renvoie un tableau avec le nombre d'occurrences de chaque lettre de l'alphabet dans le texte
    """
    hist=[0.0]*len(alphabet)
    for l in txt :
        if l.isalpha():
            index=ord(l.upper())-ord('A')
            hist[index]+=1.0
    return hist


# Renvoie l'indice dans l'alphabet
# de la lettre la plus fréquente d'un texte
def lettre_freq_max(txt):
    """
    Fonction qui renvoie l'indice dans l’alphabet de la lettre qui apparaît le plus grand nombre 
    de fois dans le texte donné en parametre
    """
    hist=freq(txt)
    max_value=max(hist)
    for i in range (0,len(hist)):
        if (max_value == hist[i]): 
            return i
    return 0


# indice de coïncidence
def indice_coincidence(hist):
    """
    Fonction qui prend en argument un tableau de frequences et renvoi l'indice de coincidence
    """
    total=sum(hist)
    somme=0
    if total <= 1:
        return 0.0
    for i in range (len(hist)):
            somme+= hist[i]*(hist[i]-1)
    return somme / (total*(total-1))


# Recherche la longueur de la clé
def longueur_clef(cipher):
    """
    Fonction qui renvoi la longueur de la clef suposÃ©e de vigenere avec le texte passÃ© en argument
    """
    resultat=0
    
    for longeur_clef in range (1,21):
        j=0
        tab= [""] * longeur_clef
        for l in cipher:
            tab[j%longeur_clef]=tab[j%longeur_clef]+ l
            j=(j+1)%longeur_clef
        somme = 0   
        for i in range (longeur_clef):
            hist=freq(tab[i])
            somme += indice_coincidence(hist)
        moy = somme/longeur_clef
        if moy>0.06: 
            return longeur_clef
    return 0

    
# Renvoie le tableau des décalages probables étant
# donné la longueur de la clé
# en utilisant la lettre la plus fréquente
# de chaque colonne
def clef_par_decalages(cipher, key_length):
    """
    Fonction qui prend un texte et la taille de la clef et renvoie la clef sous forme d'une table de décalages En supposant que la lettre qui apparait le plus est E
    """
    decalages=[0]*key_length
    tab= [""] * key_length
    
    for i in range(len(cipher)):
        tab[i % key_length] += cipher[i]
        
    for j in range(key_length):
        pos_max=lettre_freq_max(tab[j])
        decalages[j]= (pos_max-4)%26
    return decalages
    
    
    
    
# Cryptanalyse V1 avec décalages par frequence max
def cryptanalyse_v1(cipher):
    """
    Fonction qui cryptanalyse un texte passé en argument en utilisant la longuer de la clef et 
    les decalages de chaque colonne
    """
    key_length= longueur_clef(cipher)
    key= clef_par_decalages(cipher, key_length)
    return dechiffre_vigenere(cipher, key)
    
"""
En lancant le test 5, 18 tests sont correctement cryptanalysé sur 100 tests. 
Ceci montre que utiliser les lettre de frequences maximale pour dechiffrer n'est pas tres efficace.
Le decryptage avec ses methode dependent trop de details comme la taille du texte donc la frequence de lettre et surtout celle de E est a ce mefié. Il suffit d'une petite variation pour qu'il se trompe de décalage
"""


################################################################


### Les fonctions suivantes sont utiles uniquement
### pour la cryptanalyse V2.

# Indice de coincidence mutuelle avec décalage
def indice_coincidence_mutuelle(h1,h2,d):
    """
    Fonction ayant en argument les tableaux de frequences  du texte 1 et du texte 2 et un decalage d et qui  renvoie l'indice de coencidence du texte 1 et du texte 2 qui aurait été décalé de d positions
    """
    somme=0
    for i in range(len(alphabet)):
        somme+=h1[i]*h2[(i+d)%26]
    
    return somme/(sum(h1)*sum(h2))

# Renvoie le tableau des décalages probables étant
# donné la longueur de la clé
# en comparant l'indice de décalage mutuel par rapport
# à la première colonne
def tableau_decalages_ICM(cipher, key_length):
	"""
	Fonction qui prend en argument un texte et la taille de la clef et renvoi le tableau de decalage probable d'une colonne par rapport à la precedente
	"""
	decalages=[0]*key_length
	tab= [""] * key_length

	for i in range(len(cipher)):
		tab[i % key_length] += cipher[i]

	
	for j in range (1,key_length): 
		max_icm=0
		for d in range(len(alphabet)):
			icm= indice_coincidence_mutuelle(freq(tab[0]),freq(tab[j]),d)
			if(icm>max_icm):
				max_icm=icm
				decalages[j]=d
	return decalages

# Cryptanalyse V2 avec décalages par ICM
def cryptanalyse_v2(cipher):
	"""
	 Fonction qui cryptanalyse un texte passé en argument en utilisant la longuer de la clef et le decalage par rapport à la premiere colonne
	"""

	key_length=longueur_clef(cipher)
	decalages= tableau_decalages_ICM(cipher, key_length)

	tab= [""] * key_length


	for i in range(len(cipher)):
		tab[i % key_length] += cipher[i]
		
	for i in range( key_length):
		tab[i]=dechiffre_cesar(tab[i], decalages[i])
		
	txt=""
	l=0
	while len(txt)<(len(cipher)):
		for m in range(key_length):
			if l < len(tab[m]):
				txt+=tab[m][l]
		l += 1
	
	
	pos_max=lettre_freq_max(txt)
	
	d= (pos_max-(ord('E') - ord('A')))%26
	return dechiffre_cesar(txt, d)

"""
En lancant le test 7, 43 tests sont correctement cryptanalysé sur 100 tests. 
Ceci montre que utiliser les lettre de frequences maximale pour dechiffrer n'est pas tres efficace.
Le decryptage avec ses methode dependent trop de details comme la taille du texte donc la frequence de lettre et surtout celle de E est a ce mefié. Il suffit d'une petite variation pour qu'il se trompe de décalage
"""
################################################################


### Les fonctions suivantes sont utiles uniquement
### pour la cryptanalyse V3.

# Prend deux listes de même taille et
# calcule la correlation lineaire de Pearson

def correlation(L1,L2):
    """
    Fonction qui renvoie la valeur de la correlation entre les listes L1 et L2 de même longueur, 
    correspondant à deux variables aléatoires
    """
    
    n = len(L1)
    s1 = sum(L1)
    s2 = sum(L2)
    espX = (1/n) * s1  
    espY = (1/n) * s2
    num = 0
    r1 = 0
    r2 = 0
    for i in range (0,n):
        num += ((L1[i] - espX) * (L2[i] - espY))
        r1 +=  (L1[i] - espX) **2
        r2 +=  (L2[i] - espY) **2
    res = num / ((r1**0.5)* (r2**0.5))
    return round(res, 10)









# Renvoie la meilleur clé possible par correlation
# étant donné une longueur de clé fixée
def clef_correlations(cipher, key_length):
    """
    Documentation à écrire
    """
    key=[0]*key_length
    score = 0.0
    moy= [0]*key_length
    tab= [""] * key_length

    for i in range(len(cipher)):
        tab[i % key_length] += cipher[i]

    for i in range(len(tab)):
        max_score=-1
        for d in range (len(alphabet)):
            score_default= correlation(freq(dechiffre_cesar(tab[i], d)),freq_FR)
            if (max_score < score_default):
                max_score = score_default
                key[i]= d
        moy[i]= max_score
        
        somme=0.0
        for i in moy:
            somme= i
        score = somme/len(moy)

    print (score, key)
    return (score, key)















"""on essaye avec tout les décalage possible et quand Pearson est grand on cnsidere que c'est le bon décalage"""


# Cryptanalyse V3 avec correlations
def cryptanalyse_v3(cipher):
    """
    Documentation à écrire
    """
    
    
    
    return "TODO"


################################################################
# NE PAS MODIFIER LES FONCTIONS SUIVANTES
# ELLES SONT UTILES POUR LES TEST D'EVALUATION
################################################################


# Lit un fichier et renvoie la chaine de caracteres
def read(fichier):
    f=open(fichier,"r")
    txt=(f.readlines())[0].rstrip('\n')
    f.close()
    return txt

# Execute la fonction cryptanalyse_vN où N est la version
def cryptanalyse(fichier, version):
    cipher = read(fichier)
    if version == 1:
        return cryptanalyse_v1(cipher)
    elif version == 2:
        return cryptanalyse_v2(cipher)
    elif version == 3:
        return cryptanalyse_v3(cipher)

def usage():
    print ("Usage: python3 cryptanalyse_vigenere.py -v <1,2,3> -f <FichierACryptanalyser>", file=sys.stderr)
    sys.exit(1)

def main(argv):
    size = -1
    version = 0
    fichier = ''
    try:
        opts, args = getopt.getopt(argv,"hv:f:")
    except getopt.GetoptError:
        usage()
    for opt, arg in opts:
        if opt == '-h':
            usage()
        elif opt in ("-v"):
            version = int(arg)
        elif opt in ("-f"):
            fichier = arg
    if fichier=='':
        usage()
    if not(version==1 or version==2 or version==3):
        usage()

    print("Cryptanalyse version "+str(version)+" du fichier "+fichier+" :")
    print(cryptanalyse(fichier, version))
    
if __name__ == "__main__":
   main(sys.argv[1:])
