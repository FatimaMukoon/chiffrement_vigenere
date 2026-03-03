# Sorbonne Université 3I024 2024-2025
# TME 2 : Cryptanalyse du chiffre de Vigenere
#
# Etudiant.e 1 : Mukoon Fatima 21306344
# Etudiant.e 2 : Rodrigues De Araujo Cidalia 21238663

import sys, getopt, string, math

# Alphabet français
alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Fréquence moyenne des lettres en français
freq_FR =[ 0.09213414037491088,0.010354463742221126,0.030178915678726964,0.03753683726285317,0.17174710607479665
,0.010939030914707838,0.01061497737343803,0.010717912027723734,0.07507240372750529
,0.003832727374391129,6.989390105819367e-05,0.061368115927295096,0.026498684088462805
,0.07030818127173859,0.049140495636714375,0.023697844853330825,0.010160031617459242
,0.06609294363882899,0.07816806814528274,0.07374314880919855,0.06356151362232132
,0.01645048271269667,1.14371838095226e-05,0.004071637436190045,0.0023001447439151006,0.0012263202640210343]

"""on obtient freq_FR en faisant la commende : 21238663@ppti-14-305-17:/users/nfs/Etu3/21238663/l3/crypto/tme1-chiffrement_mono$ python3 frequence.py textes/germinal_nettoye 
A 0.09213414037491088
B 0.010354463742221126
C 0.030178915678726964
D 0.03753683726285317
E 0.17174710607479665
F 0.010939030914707838
G 0.01061497737343803
H 0.010717912027723734
I 0.07507240372750529
J 0.003832727374391129
K 6.989390105819367e-05
L 0.061368115927295096
M 0.026498684088462805
N 0.07030818127173859
O 0.049140495636714375
P 0.023697844853330825
Q 0.010160031617459242
R 0.06609294363882899
S 0.07816806814528274
T 0.07374314880919855
U 0.06356151362232132
V 0.01645048271269667
W 1.14371838095226e-05
X 0.004071637436190045
Y 0.0023001447439151006
Z 0.0012263202640210343
"""


# Chiffrement César
def chiffre_cesar(txt, key):
    """
    Chiffre un message txt avec le chiffrement de César. 
    txt : chaine de caractère (A à Z)
    key : le décalage en entier
    """
    res = ""
    for c in txt:
        n = chr((ord(c)-ord('A')+ key )%26 + ord('A'))
        res += n
    return res
    
    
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
    Renvoie la meilleure clé possible par corrélation pour un texte chiffré donné
    en fonction d'une longueur de clé fixée, en utilisant des techniques de corrélation 
    basées sur la fréquence des lettres.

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
            somme+= i
        score = somme/len(moy)


    return (score, key)






# Cryptanalyse V3 avec correlations
def cryptanalyse_v3(cipher):
    """
    Fonction qui cryptanalyse un texte chiffre avec Vigenere en utilisant la methode suivante :
    - On teste toutes les longueurs de clef de 1 a 20
    - Pour chaque longueur k, on calcule la clef qui maximise la correlation (clef_correlations)
    - On suppose que la bonne longueur de clef est celle qui maximise la moyenne des correlations
    - On dechiffre ensuite le texte avec dechiffre_vigenere et la meilleure clef trouvee
    """
    meilleur_score = -1.0
    meilleure_clef = [0]

    # On teste toutes les tailles de clef possibles (<= 20)
    for key_length in range(1, 21):
        (score, key) = clef_correlations(cipher, key_length)

        if score > meilleur_score:
            meilleur_score = score
            meilleure_clef = key

    return dechiffre_vigenere(cipher, meilleure_clef)




"""
RESULTATS (Q15) :

En lancant le test 9, on observe en general un bien meilleur taux de succes que V1 et V2 (car la correlation utilise toute la distribution des lettres, pas seulement la lettre la plus frequente). (94 test/100 on etait déchiffrer)

Les textes qui echouent ont souvent les caracteristiques suivantes :
- Textes trop courts : chaque colonne contient peu de lettres, donc les frequences sont instables.
  La correlation devient peu fiable et plusieurs decalages peuvent avoir des scores proches.
- Clef trop longue par rapport au texte : si key_length est grand, alors certaines colonnes sont
  minuscules (voire taille 1 ou 2), ce qui rend impossible une estimation statistique correcte.
- Textes qui ne ressemblent pas au francais "standard" : par exemple un texte tres technique,
  une suite de mots rares, un texte avec beaucoup de noms propres, ou une distribution de lettres
  atypique. Dans ce cas, la reference freq_FR ne correspond pas bien, donc la correlation peut
  favoriser un mauvais decalage.
- Textes avec repartition de lettres "plate" ou repetitive (ex: beaucoup de memes lettres) :
  la variance peut etre faible, et la discrimination par correlation est mauvaise.

La methode repose sur une hypothese statistique : "apres bon dechiffrement, les frequences des lettresressemblent au francais". Si le texte est trop court, ou si le contenu n'a pas une distribution prochede freq_FR, alors l'optimisation de Pearson peut se tromper sur les decalages et/ou sur la longueur de clef.
"""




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
