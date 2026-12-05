# AlertGraph V2 — état de la recherche

V1 reste figée. V2 sépare les candidats observables, les paires à supervision vérifiée, les scores du modèle et les arêtes du graphe reconstruit. Les compressions C0/C1/C2 et les générateurs V2-0/V2-3 sont comparés à domaines et adjudications déclarés. La vérité terrain intervient après la construction des caractéristiques. Les partitions sont disjointes par campagne physique. Aucun entraînement réel V2. `training_ready: false`.

## Résultats publiables

- **Sysmon**. Le collecteur binaire sépare stdout et stderr, couvre le UTF-16LE avec et sans BOM et rejette une empreinte manquante, multiple ou mal formée ainsi qu’une erreur native. Une lecture administrative réelle a corroboré le décodage. Le test publiable émule le flux natif avec des empreintes synthétiques.
- **Linux Audit**. Pour la version audit-userspace 3.1.2 étudiée, le journal disque omet EOE et le dispatcher peut le recevoir. Le comparateur vérifie la concordance exacte et la continuité des deux flux. PROCTITLE, la cardinalité des PATH et les arguments EXECVE constituent un diagnostic de structure. La preuve native de complétude demeure obligatoire. [Source auditd](https://raw.githubusercontent.com/linux-audit/audit-userspace/v3.1.2/src/auditd.c#L229-L268)
- **Observation des cycles de vie**. Le code vérifie les identités procfs, un descripteur de processus retenu, les sockets indépendants et, pour HTTP/TCP, la fermeture native corroborée par un recensement indépendant des descripteurs. Les contrôles synthétiques distinguent décès du processus, fermeture de socket et nettoyage.
- **Enrichissement borné**. Sur 55 paires d’ancrage d’une campagne historique, 154 enregistrements d’archive examinés avec des bornes d’arrivée au Manager n’ont changé aucun vecteur. Les trois caractéristiques causales directes étudiées étaient indisponibles. Cette mesure reste distincte des liens contextuels dans un graphe enrichi.
- **Reconstruction et contrastes**. Sur une fixture à deux cœurs et chemins redondants, la sélection par cœurs réduit les composantes mixtes de 1 à 0 et porte le B³ F1 de 0,750 à 1,000. La même approche fragmente certaines instances lorsque la couverture technique est disjointe. L’audit des paires à signatures identiques distingue l’observabilité par classe et la concordance conditionnelle entre valeurs disponibles. TF-IDF et embeddings restent complémentaires.

## Reprise

Le paquet d’activation Sysmon v3 et son reçu de qualification binaire sont conservés dans la passation locale. W2, Linux mixte, sudo 2.1 et HTTP/TCP restent suspendus aux preuves natives, à la qualification des lanceurs et, selon le scénario, à l’audit temporel frais et à l’autorisation de lancement. Aucun nouvel ajout supervisé à l’issue de cette tranche. Les traces brutes, preuves scellées, environnements d’exécution et identifiants de laboratoire restent locaux.
