# Rapport d’investigation SOC — Échecs de connexion répétés

## 1. Présentation

Ce rapport présente l’investigation d’échecs répétés d’authentification Windows dans un environnement Active Directory de laboratoire, à l’aide de Splunk Enterprise.

L’objectif est d’analyser les échecs de connexion, de valider une règle de détection et de documenter les résultats selon une démarche d’investigation SOC.

**Statut de l’investigation :** détection validée — activité malveillante non confirmée.

## 2. Environnement du laboratoire

- **SIEM :** Splunk Enterprise
- **Infrastructure d’identité :** Windows Server Active Directory
- **Source de données :** journaux de sécurité Windows
- **Cas de détection :** AD-007 — Détection d’une potentielle attaque par force brute
- **Identifiant d’événement Windows :** `4625` — Échec d’ouverture de session

## 3. Résumé de l’alerte

Lors d’un test contrôlé dans le laboratoire, 13 tentatives de connexion échouées ont été observées. Ce nombre dépasse le seuil configuré de cinq échecs sur une période de 15 minutes.

| Élément | Détail |
|---|---|
| Identifiant de détection | AD-007 |
| Nom de la détection | Détection d’une potentielle attaque par force brute |
| Identifiant d’événement | 4625 |
| Seuil configuré | 5 échecs sur 15 minutes |
| Tentatives observées pendant le test | 13 échecs |
| Résultat | Seuil dépassé |
| Qualification | Activité d’authentification suspecte, attaque non confirmée |

Ce résultat valide le fonctionnement de la règle dans les conditions du test. Il ne prouve pas, à lui seul, qu’une attaque par force brute a eu lieu.

## 4. Objectifs de l’investigation

- Examiner les événements d’échec d’authentification.
- Identifier les comptes ciblés et les informations sur les sources lorsque celles-ci sont disponibles.
- Examiner la chronologie des événements et les regroupements d’échecs.
- Rechercher d’éventuelles connexions réussies à proximité des échecs.
- Évaluer les éléments de preuve sans tirer de conclusions non démontrées.
- Documenter les constats et les actions recommandées.

## 5. Requêtes d’investigation Splunk

### 5.1 Rechercher les échecs de connexion

```spl
index=windows EventCode=4625
| table _time host EventCode _raw
| sort - _time
```

**Objectif :** afficher les événements d’échec de connexion, leurs horodatages, les machines concernées et les détails bruts des événements Windows.

### 5.2 Regrouper les échecs par compte ciblé

```spl
index=windows EventCode=4625
| rex field=_raw "Compte pour lequel(?s).*?Nom du compte[^:]*:\s*(?<compte_cible>[^\r\n]+)"
| eval compte_cible=trim(compte_cible)
| stats count AS nb_echecs BY compte_cible
| sort - nb_echecs
```

**Objectif :** compter les échecs de connexion par compte ciblé afin d’identifier les comptes nécessitant une analyse prioritaire.

**Remarque :** cette requête regroupe les événements par compte. Elle ne réalise pas de regroupement par adresse IP source.

### 5.3 Examiner les connexions réussies

```spl
index=windows EventCode=4624
| table _time host EventCode _raw
| sort - _time
```

**Objectif :** examiner les ouvertures de session réussies pendant la période concernée et rechercher d’éventuels liens avec les échecs observés.

Il convient de limiter la période de recherche aux événements précédant et suivant les tentatives suspectes.

### 5.4 Examiner les échecs d’un compte précis

```spl
index=windows EventCode=4625 host="W10-1"
| rex field=_raw "Compte pour lequel(?s).*?Nom du compte[^:]*:\s*(?<compte_cible>[^\r\n]+)"
| eval compte_cible=trim(compte_cible)
| search compte_cible="soc-test01"
| stats count AS total_echecs
        min(_time) AS premier_echec
        max(_time) AS dernier_echec
| eval premier_echec=strftime(premier_echec,"%d/%m/%Y %H:%M:%S")
| eval dernier_echec=strftime(dernier_echec,"%d/%m/%Y %H:%M:%S")
```

**Objectif :** déterminer le nombre d’échecs associés au compte étudié ainsi que les horodatages du premier et du dernier événement dans la période sélectionnée.

## 6. Résultats de l’investigation

### 6.1 Échecs de connexion observés sur sept jours

L’analyse des événements Windows de sécurité (`EventCode=4625`) a permis d’identifier **19 échecs de connexion** associés au compte `soc-test01` sur la machine `W10-1` pendant la période de sept jours examinée.

| Élément | Résultat observé |
|---|---|
| Machine | `W10-1` |
| Compte ciblé | `soc-test01` |
| Nombre d’échecs | 19 |
| Premier échec | 01/12/2026 à 16:39:18 |
| Dernier échec | 03/12/2026 à 15:11:11 |
| Identifiant d’événement | 4625 |
| Sous-état observé | `0xC000006A` |
| Adresse source observée dans l’événement examiné | `127.0.0.1` |

Le sous-état `0xC000006A` correspond à un mot de passe incorrect.

L’adresse `127.0.0.1` est une adresse de boucle locale. Dans l’événement examiné, elle ne permet pas d’identifier un poste distant à l’origine de la tentative.

### 6.2 Analyse de la chronologie

Les événements présentent plusieurs regroupements temporels :

- **2 décembre :** six échecs dans la tranche de cinq minutes autour de 12:40 et six dans celle autour de 12:45.
- **3 décembre :** cinq échecs entre 15:11:04 et 15:11:11, soit environ huit secondes.

Le regroupement du 3 décembre correspond à une série rapprochée d’échecs d’authentification. Ce comportement peut justifier une investigation complémentaire, mais ne suffit pas à confirmer une attaque.

Les événements examinés indiquent également un type d’ouverture de session `2` et le processus appelant `C:\Windows\System32\svchost.exe`. Ces informations doivent être interprétées dans le contexte du laboratoire et ne démontrent pas, à elles seules, une activité malveillante.

### 6.3 Validation de la détection AD-007

La règle AD-007 est conçue pour détecter une série d’échecs de connexion dépassant un seuil défini.

Lors du test contrôlé de validation, **13 tentatives échouées ont été observées**, dépassant le seuil configuré de cinq échecs sur 15 minutes.

Les 19 échecs recensés sur sept jours constituent un résultat d’investigation distinct. Faute de corrélation temporelle complète, il n’est pas possible d’affirmer que tous ces événements proviennent du test contrôlé.

**Résultat :** la règle a été validée dans les conditions du test. L’origine de l’ensemble des échecs observés sur sept jours n’est pas entièrement établie.

### 6.4 Limites de l’investigation

Les éléments disponibles permettent d’identifier le compte ciblé, la machine concernée, la chronologie des échecs et certaines informations présentes dans les événements Windows.

Cependant, ils ne permettent pas, à eux seuls :

- d’attribuer tous les événements au test contrôlé ;
- d’identifier un poste distant à partir de l’adresse de boucle locale observée ;
- de confirmer qu’une attaque réelle a eu lieu ;
- de déterminer l’intention derrière toutes les tentatives.

## 7. Analyse de l’analyste

Les échecs d’authentification répétés et leur regroupement dans le temps justifient une analyse complémentaire.

Plusieurs causes peuvent expliquer ce comportement : erreurs de saisie, service automatisé, mauvaise configuration, test de sécurité autorisé ou activité malveillante.

L’analyse doit donc reposer sur la chronologie, les événements bruts, le contexte du compte et les éventuelles activités connexes plutôt que sur le seul nombre d’échecs.

**Évaluation finale :** des échecs d’authentification répétés ont été observés et la règle AD-007 a été validée lors d’un test contrôlé. Les éléments disponibles ne suffisent pas à confirmer une attaque par force brute ni à qualifier l’activité d’incident de sécurité avéré.

## 8. Actions recommandées

1. Vérifier les événements Windows bruts pour confirmer les comptes et les informations sur les sources.
2. Corréler les échecs avec les connexions réussies sur la même période.
3. Examiner les types d’ouverture de session et les processus associés.
4. Rechercher d’autres événements suspects sur `W10-1` et les autres machines du laboratoire.
5. Vérifier si les tentatives correspondent à un test autorisé ou à un comportement administratif attendu.
6. Conserver les événements pertinents et documenter la chronologie de l’investigation.
7. Appliquer la procédure de réponse aux incidents appropriée si des éléments supplémentaires confirment un comportement suspect.

## 9. Conclusion

Ce laboratoire démontre l’utilisation de Splunk pour rechercher et analyser les échecs d’authentification Windows, examiner leur chronologie et valider une règle de détection fondée sur un seuil.

Le test contrôlé a généré 13 échecs de connexion et dépassé le seuil configuré de cinq échecs sur 15 minutes. Par ailleurs, 19 échecs associés au compte `soc-test01` ont été recensés sur `W10-1` pendant les sept derniers jours examinés.

Ces deux résultats doivent être distingués, car leur correspondance complète n’a pas été établie. Des vérifications complémentaires seraient nécessaires pour déterminer l’origine de tous les événements et évaluer l’existence éventuelle d’une activité malveillante.

## Détection associée

Cette investigation s’appuie sur la règle AD-007 créée et testée dans le laboratoire :

[Consulter la règle AD-007 — Détection d’une potentielle attaque par force brute](../06-active-directory-detection/detections/AD-007-potential-brute-force.spl)

## 10. Compétences démontrées

- Utilisation de Splunk SPL pour l’investigation.
- Analyse des journaux de sécurité Windows.
- Surveillance des authentifications Active Directory.
- Validation de règles de détection.
- Agrégation et analyse chronologique d’événements.
- Interprétation des codes d’état et de sous-état Windows.
- Évaluation des éléments de preuve et des limites d’une investigation.
- Rédaction d’un rapport d’investigation SOC.
