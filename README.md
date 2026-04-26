# 🔐 Rapport d'Audit de Sécurité Mobile — Analyse Statique

> **Outil d'analyse :** MobSF (Mobile Security Framework) | **Environnement :** VM Mobexler  
> **Type d'analyse :** Statique (SAST) | **Date :** Avril 2026  
> **Analyste :** FATH Othmane

---

## 1. Informations Générales

| Propriété            | Valeur                                                             |
|----------------------|--------------------------------------------------------------------|
| **Nom de l'application** | APK-Analysis                                                  |
| **Package**          | `com.example.apk_analysis`                                         |
| **Fichier analysé**  | `app-debug.apk`                                                    |
| **Taille**           | 13.28 MB                                                           |
| **SHA-256**          | `8611538c1fd14f77e126854ae5a994a33bf1f3c2f914bdda774a62fa8bfcbfb5` |
| **Score de sécurité**| **33 / 100** — ⚠️ HIGH RISK                                        |
| **Grade MobSF**      | **C**                                                              |
| **Type de signature**| Certificat de debug (non production)                               |

---

## 2. Résumé Exécutif

L'analyse statique de l'application `com.example.apk_analysis` révèle une **posture de sécurité critique**, reflétée par un score MobSF de **33/100 (Grade C — HIGH RISK)**. Cette application présente de multiples vulnérabilités fondamentales qui la rendent **inapte à un déploiement en production**.

### Vue d'ensemble des risques

| Sévérité     | Nombre de findings | Catégories concernées                           |
|--------------|--------------------|-------------------------------------------------|
| 🔴 Critique  | 3                  | Signature debug, flags manifest, cryptographie  |
| 🟠 Haute     | 1                  | Secrets hardcodés                               |
| 🟡 Moyenne   | 1                  | Composant exporté non sécurisé                  |

### Synthèse

L'application cumule plusieurs anti-patterns de sécurité majeurs :

- Elle est **signée avec un certificat de debug**, rendant triviale toute tentative d'interception ou de remplacement de l'APK.
- Les flags `debuggable` et `testOnly` activés dans le manifeste exposent l'application à des **attaques de débogage à distance** (ex. via `adb`).
- L'usage de **AES en mode ECB** constitue une faiblesse cryptographique documentée, permettant des attaques par analyse de motifs sur les données chiffrées.
- La présence d'une **clé hardcodée** dans le code source compromet irrémédiablement la confidentialité des données qu'elle protège.

> ⚠️ **Conclusion :** Cette application ne doit en aucun cas être distribuée publiquement en l'état. Un cycle complet de remédiation est requis avant tout déploiement.

---

## 3. Analyse du Manifeste & Permissions

### 3.1 Signature de l'application

L'APK est signé avec un **certificat de débogage auto-signé**, généré automatiquement par Android Studio. Ce type de certificat :

- N'est **pas approuvé** par les stores applicatifs (Google Play).
- Permet à un attaquant de **recompiler et re-signer** l'application sans être détecté par l'utilisateur.
- Invalide toute chaîne de confiance sur l'intégrité du binaire.

```
[!] L'application utilise un certificat de debug.
    → Risque : Falsification et redistribution de l'APK facilitées.
```

### 3.2 Flags dangereux dans `AndroidManifest.xml`

```xml
<!-- ❌ DANGEREUX — À ne jamais inclure en production -->
<application
    android:debuggable="true"
    android:testOnly="true"
    ... >
```

| Flag                      | Risque associé                                                                 |
|---------------------------|--------------------------------------------------------------------------------|
| `android:debuggable="true"` | Permet l'attachement d'un débogueur distant via `adb`. Un attaquant peut inspecter la mémoire, modifier le flux d'exécution, extraire des secrets à chaud. |
| `android:testOnly="true"`   | Signale que l'application est en mode test. Google Play refuse les APK avec ce flag. Peut activer des comportements non sécurisés intentionnels de développement. |

**Vecteur d'attaque concret :**

```bash
# Un attaquant avec accès physique ou réseau peut exécuter :
adb shell am start -D -n com.example.apk_analysis/.MainActivity
# Puis attacher un débogueur JDWP pour inspecter la mémoire en temps réel.
```

### 3.3 Broadcast Receiver exposé

```xml
<!-- Composant exporté sans restriction de permission -->
<receiver android:name="androidx.profileinstaller.ProfileInstallReceiver"
          android:exported="true" />
```

Le `ProfileInstallReceiver` est exposé publiquement sans permission de protection. Tout processus tiers sur le même appareil peut lui envoyer des `Intent` arbitraires, potentiellement déclenchant des comportements imprévus.

---

## 4. Analyse du Code & Cryptographie

### 4.1 Utilisation d'AES en mode ECB — CWE-327

**Localisation dans le code :**

```java
// ❌ Implémentation vulnérable détectée
Cipher cipher = Cipher.getInstance("AES");
// Équivalent à : Cipher.getInstance("AES/ECB/PKCS5Padding")
// Le mode ECB est sélectionné par défaut.
```

**Pourquoi le mode ECB est dangereux :**

Le mode ECB (Electronic Codebook) chiffre chaque bloc de 16 octets **indépendamment**. Des données identiques produisent **toujours le même bloc chiffré**, rendant les patterns visuellement identifiables.

```
Texte clair :    [BLOC_A] [BLOC_A] [BLOC_B]
Chiffré ECB :    [CIPHER_A] [CIPHER_A] [CIPHER_B]  ← patterns conservés !

Texte clair :    [BLOC_A] [BLOC_A] [BLOC_B]
Chiffré CBC :    [X7f3a] [9bKm2] [pQ8rT]           ← patterns masqués ✓
```

| Critère               | AES-ECB ❌         | AES-CBC / AES-GCM ✅         |
|-----------------------|--------------------|------------------------------|
| Vecteur d'initialisation | Non requis      | Requis (IV aléatoire)        |
| Confidentialité des patterns | Non          | Oui                          |
| Intégrité des données | Non               | Oui (GCM uniquement)         |
| Résistance au replay  | Non               | Oui (avec IV unique)         |

**Références :** CWE-327 (Use of a Broken or Risky Cryptographic Algorithm) | MSTG-CRYPTO-2

### 4.2 Secret hardcodé dans le code source

MobSF a détecté la présence d'une clé cryptographique directement dans le code source :

```java
// ❌ Clé hardcodée — CRITIQUE
private static final String SECRET_KEY = "8d127684cbc37c17616d806cf50473cc";
```

**Risques :**

- La clé est **extractible par décompilation** avec des outils comme `jadx` ou `apktool` en moins d'une minute.
- Toute donnée chiffrée avec cette clé est **considérée comme compromise**.
- La clé ne peut pas être révoquée sans mise à jour de l'application.

**Vérification par décompilation (démonstration) :**

```bash
# Extraction triviale avec jadx
jadx app-debug.apk -d output/
grep -r "8d127684" output/
# → Résultat immédiat : chemin complet + contexte d'utilisation
```

---

## 5. Corrélation OWASP MASVS

### Mapping des vulnérabilités aux standards OWASP

| Finding                        | MASVS ID         | Niveau requis | Statut   | Description du standard                                      |
|-------------------------------|------------------|---------------|----------|--------------------------------------------------------------|
| AES mode ECB                  | MSTG-CRYPTO-2    | L1            | ❌ FAIL  | L'app ne doit pas utiliser d'algorithmes cryptographiques obsolètes ou faibles |
| Clé hardcodée                 | MSTG-STORAGE-14  | L1            | ❌ FAIL  | Aucun secret ou clé cryptographique ne doit être hardcodé dans le code |
| `android:debuggable=true`     | MSTG-RESILIENCE-2| R             | ❌ FAIL  | L'app doit être en mode release avec le débogage désactivé  |
| Certificat de debug           | MSTG-CODE-1      | L1            | ❌ FAIL  | L'app doit être signée avec un certificat de production valide |
| Broadcast Receiver exporté    | MSTG-PLATFORM-4  | L1            | ⚠️ WARN  | L'app ne doit pas exporter de composants sensibles sans permission |
| `android:testOnly=true`       | MSTG-CODE-2      | L1            | ❌ FAIL  | L'app ne doit pas être en mode test uniquement               |

### Niveau de conformité global

```
MASVS-L1 (Baseline Security) : ❌ NON CONFORME
MASVS-L2 (Defense in Depth)  : ❌ NON CONFORME
MASVS-R  (Resilience)        : ❌ NON CONFORME
```

---

## 6. Recommandations Prioritaires

### 🔴 Priorité 1 — Critique (à corriger immédiatement)

#### R1 — Remplacer AES-ECB par AES-GCM

```java
// ❌ AVANT (vulnérable)
Cipher cipher = Cipher.getInstance("AES");

// ✅ APRÈS (recommandé)
KeyGenerator keyGen = KeyGenerator.getInstance("AES");
keyGen.init(256);
SecretKey secretKey = keyGen.generateKey();

byte[] iv = new byte[12]; // 96 bits pour GCM
new SecureRandom().nextBytes(iv);
GCMParameterSpec parameterSpec = new GCMParameterSpec(128, iv);

Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, secretKey, parameterSpec);
```

> AES-GCM offre à la fois **confidentialité** et **intégrité** (authentification du chiffré), contrairement à ECB.

#### R2 — Supprimer les secrets hardcodés

```java
// ❌ AVANT
private static final String SECRET_KEY = "8d127684cbc37c17616d806cf50473cc";

// ✅ APRÈS — Utiliser Android Keystore
KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
keyStore.load(null);
KeyGenerator keyGenerator = KeyGenerator.getInstance(
    KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
keyGenerator.init(new KeyGenParameterSpec.Builder(
    "MyKeyAlias",
    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
    .build());
```

### 🔴 Priorité 2 — Critique (avant release)

#### R3 — Corriger le fichier `AndroidManifest.xml`

```xml
<!-- ✅ Configuration correcte pour la production -->
<application
    android:debuggable="false"
    android:testOnly="false"
    ... >
```

> En pratique, ces flags sont automatiquement gérés par Gradle selon le `buildType`. Vérifier la configuration dans `build.gradle` :

```groovy
buildTypes {
    release {
        debuggable false      // ← doit être false
        // testOnly est automatiquement false en release
        minifyEnabled true
        proguardFiles getDefaultProguardFile('proguard-android.txt')
    }
}
```

#### R4 — Signer avec un certificat de production

```bash
# Générer un keystore de production
keytool -genkey -v -keystore production.keystore \
        -alias myapp -keyalg RSA -keysize 2048 \
        -validity 10000

# Signer l'APK release
jarsigner -verbose -sigalg SHA256withRSA \
          -digestalg SHA-256 \
          -keystore production.keystore \
          app-release-unsigned.apk myapp
```

### 🟠 Priorité 3 — Haute

#### R5 — Restreindre le Broadcast Receiver

```xml
<!-- ✅ Ajouter une permission personnalisée ou désactiver l'export -->
<receiver
    android:name="androidx.profileinstaller.ProfileInstallReceiver"
    android:exported="false" />

<!-- OU protéger avec une permission signature-level -->
<receiver
    android:name="androidx.profileinstaller.ProfileInstallReceiver"
    android:exported="true"
    android:permission="com.example.apk_analysis.PROFILE_INSTALL" />
```

### Checklist de remédiation

- [ ] Remplacer `Cipher.getInstance("AES")` par `AES/GCM/NoPadding`
- [ ] Migrer les clés vers Android Keystore
- [ ] Supprimer `android:debuggable="true"` du manifeste
- [ ] Supprimer `android:testOnly="true"` du manifeste
- [ ] Signer l'APK avec un certificat de production valide
- [ ] Restreindre ou supprimer l'export du `ProfileInstallReceiver`
- [ ] Activer ProGuard/R8 pour l'obfuscation du code en release
- [ ] Effectuer une nouvelle analyse MobSF après corrections (objectif : score > 70/100)

---

## 7. Annexes

### Outils utilisés

| Outil    | Version | Usage                          |
|----------|---------|--------------------------------|
| MobSF    | Latest  | Analyse statique principale    |
| Mobexler | VM      | Environnement d'analyse isolé  |
| jadx     | -       | Décompilation de vérification  |
| apktool  | -       | Inspection du manifeste        |

### Références

- [OWASP MASVS](https://mas.owasp.org/MASVS/) — Mobile Application Security Verification Standard
- [CWE-327](https://cwe.mitre.org/data/definitions/327.html) — Use of a Broken or Risky Cryptographic Algorithm
- [Android Security Best Practices](https://developer.android.com/topic/security/best-practices)
- [Android Keystore System](https://developer.android.com/training/articles/keystore)
- [NIST SP 800-38D](https://csrc.nist.gov/publications/detail/sp/800/38/d/final) — Recommandations pour AES-GCM

---

*Rapport généré dans le cadre d'un exercice académique de cybersécurité mobile.*  
*Ce document est confidentiel et destiné à un usage pédagogique uniquement.*
