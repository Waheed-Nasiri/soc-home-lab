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

## 3. Résumé de l'alerte

Lors d’un test contrôlé dans le laboratoire, 13 tentatives de connexion échouées ont été observées. Ce nombre dépasse le seuil configuré de cinq échecs sur une période de 15 minutes.

| Élément | Détail |
|---|---|
| Identifiant de détection | AD-007 |
| Nom de la détection | Détection d’une potentielle attaque par force brute |
| Identifiant d’événement | 4625 |
| Seuil configuré | 5 échecs |
| Tentatives observées | 13 échecs |
| Résultat | Seuil dépassé |
| Qualification finale | Activité d’authentification suspecte, attaque non confirmée |

Ce résultat valide le fonctionnement de la règle dans les conditions du test. Il ne prouve pas, à lui seul, qu’une attaque par force brute a eu lieu.

## 4. Objectifs de l’investigation

- Examiner les événements d’échec d’authentification.
- Identifier le compte ciblé et les informations sur la source lorsque celles-ci sont disponibles.
- Vérifier que les événements respectent le seuil de détection.
- Déterminer quelles preuves supplémentaires sont nécessaires.
- Documenter les constats et les actions recommandées.

## 5. Requêtes d’investigation Splunk

### 5.1 Rechercher les échecs de connexion

```spl
index=windows EventCode=4625
| table _time host EventCode _raw
| sort - _time
```

**Objectif :** afficher les événements d’échec de connexion, leurs horodatages, les machines concernées et les détails bruts des événements Windows.

### 5.2 Regrouper les échecs par compte et adresse IP source

```spl
index=windows EventCode=4625
| rex field=_raw "Compte pour lequel(?s).*?Nom du compte[^:]*:\s*(?<compte_cible>[^\r\n]+)"
| eval compte_cible=trim(compte_cible)
| stats count AS nb_echecs BY compte_cible
| sort - nb_echecs
```

**Objectif :** compter les échecs de connexion par compte ciblé afin d’identifier les comptes qui nécessitent une analyse prioritaire.

**Remarque :** cette requête regroupe les événements par compte. Elle ne réalise pas de regroupement par adresse IP source. L’extraction du compte doit être vérifiée dans les événements bruts avant d’interpréter les résultats.

### 5.3 Examiner les connexions réussies

```spl
index=windows EventCode=4624
| table _time host EventCode _raw
| sort - _time
```

**Objectif :** examiner les ouvertures de session réussies pendant la période concernée et rechercher d’éventuels liens avec les échecs observés.

Il convient de limiter la période de recherche aux événements précédant et suivant les tentatives suspectes.

## 6. Résultats de l’investigation

### Éléments observés

- Treize échecs de connexion ont été observés pendant le test contrôlé.
- Le seuil configuré de cinq échecs a été dépassé.
- Le cas de détection AD-007 a été validé dans les conditions testées.

### Vérifications complémentaires nécessaires

Avant de conclure à une activité malveillante, il reste nécessaire de :

- confirmer les horodatages et l’ordre des événements ;
- vérifier le compte ciblé et les informations sur la source dans les événements bruts ;
- déterminer si les tentatives proviennent d’une seule source ou de plusieurs ;
- examiner les connexions réussies à proximité des événements concernés ;
- vérifier si l’activité correspond à un test autorisé ou à un comportement administratif attendu.

Les résultats disponibles ne permettent pas, à eux seuls, d’établir l’origine, l’intention ou la réussite d’une éventuelle attaque.

## 7. Analyse de l’analyste

Le nombre d’événements observés dépasse le seuil configuré et justifie donc une investigation.

Cependant, des échecs répétés de connexion peuvent avoir plusieurs causes : erreurs de saisie, services automatisés, mauvaise configuration, tests de sécurité autorisés ou activité malveillante.

**Évaluation :** le seuil de détection a été dépassé lors du test. Les éléments disponibles ne suffisent pas à confirmer une attaque par force brute ni à qualifier l’activité d’incident de sécurité avéré.

## 8. Actions recommandées

1. Vérifier le compte ciblé et les informations sur la source dans les événements Windows bruts.
2. Corréler les échecs avec les connexions réussies sur la même période.
3. Examiner les privilèges du compte concerné et son activité habituelle.
4. Rechercher d’autres indicateurs, notamment des types de connexion inhabituels ou des activités sur d’autres machines.
5. Conserver les événements pertinents et documenter la chronologie de l’investigation.
6. Appliquer la procédure de réponse aux incidents de l’organisation si des éléments supplémentaires confirment un comportement suspect.

## 9. Conclusion

Ce laboratoire démontre l’utilisation de Splunk pour analyser les échecs d’authentification Windows et valider une règle de détection fondée sur un seuil.

Le test a généré 13 échecs de connexion, dépassant le seuil configuré de cinq. Des corrélations supplémentaires et une analyse du contexte seraient nécessaires pour déterminer si cette activité correspond à une attaque réelle.

## Détection associée

Cette investigation s’appuie sur la règle de détection AD-007 déjà créée et testée dans le laboratoire :

[Consulter la règle AD-007 — Détection d’une potentielle attaque par force brute](../06-active-directory-detection/detections/AD-007-potential-brute-force.spl)
## 10. Compétences démontrées

- Utilisation de Splunk SPL pour l’investigation
- Analyse des journaux de sécurité Windows
- Surveillance des authentifications Active Directory
- Validation de règles de détection
- Agrégation et corrélation d’événements
- Évaluation des éléments de preuve
- Rédaction d’un rapport d’investigation SOC
