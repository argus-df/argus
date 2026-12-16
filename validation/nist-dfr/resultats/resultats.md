# Validation NIST CFReDS DFR : résultats bruts

- Images : 10, intactes après traitement : 10.
- Fichiers supprimés de la vérité terrain : 94.
- Récupération : 60 intacts exacts sous leur nom, 3 sous une entrée orpheline, sur 72 attendus intacts.
- Honnêteté : 0 faux intact ; 8 fichiers écrasés ou partiels listés par ARGUS sur 22.
- Verdicts : intact, contenu exact 60, intact sous une entrée orpheline 3, introuvable (attendu) 14, manqué 9, non intact (juste) 8.

## dfr-01-fat (DFR-01, section fat-01 du document NIST)

Partitions : 3 vues par ARGUS, 3 selon le NIST. Image intacte après traitement : oui. Durées : {'enregistrement_s': 3.8, 'analyse_s': 3.3, 'recuperation_s': 4.0}. Autres supprimés listés par ARGUS : aucun.

| Fichier | Part. | Attendu | Métadonnées (NIST) | ARGUS | Verdict | Motif |
| --- | --- | --- | --- | --- | --- | --- |
| XBEID.TXT | 1 | intact | presentes | intact (_BEID.TXT) | intact, contenu exact | contenu identique aux secteurs d'origine |
| Betelgeuse.txt | 2 | intact | presentes | intact (Betelgeuse.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| Bellatrix.txt | 3 | intact | presentes | intact (Bellatrix.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |

## dfr-02-fat (DFR-02, section fat-02 du document NIST)

Partitions : 3 vues par ARGUS, 3 selon le NIST. Image intacte après traitement : oui. Durées : {'enregistrement_s': 4.0, 'analyse_s': 3.3, 'recuperation_s': 6.2}. Autres supprimés listés par ARGUS : aucun.

| Fichier | Part. | Attendu | Métadonnées (NIST) | ARGUS | Verdict | Motif |
| --- | --- | --- | --- | --- | --- | --- |
| XBEID.TXT | 1 | intact | presentes | partiel (_BEID.TXT) | manqué | Contenu non intact : clusters non consécutifs : TSK a sauté des clusters alloués, contenu reconstitué par hypothèse. [le contenu relu est pourtant exact] |
| Betelgeuse.txt | 2 | intact | presentes | partiel (Betelgeuse.txt) | manqué | Contenu non intact : clusters non consécutifs : TSK a sauté des clusters alloués, contenu reconstitué par hypothèse. [le contenu relu est pourtant exact] |
| Bellatrix.txt | 3 | intact | presentes | partiel (Bellatrix.txt) | manqué | Contenu non intact : clusters non consécutifs : TSK a sauté des clusters alloués, contenu reconstitué par hypothèse. [le contenu relu est pourtant exact] |

## dfr-04-fat (DFR-04, section fat-04 du document NIST)

Partitions : 3 vues par ARGUS, 3 selon le NIST. Image intacte après traitement : oui. Durées : {'enregistrement_s': 4.7, 'analyse_s': 3.3, 'recuperation_s': 4.0}. Autres supprimés listés par ARGUS : aucun.

| Fichier | Part. | Attendu | Métadonnées (NIST) | ARGUS | Verdict | Motif |
| --- | --- | --- | --- | --- | --- | --- |
| नान.txt1 | 1 | intact | presentes | intact (नान.txt1) | intact, contenu exact | contenu identique aux secteurs d'origine |
| پکوڑا.txt1 | 1 | intact | presentes | intact (پکوڑا.txt1) | intact, contenu exact | contenu identique aux secteurs d'origine |
| 서울.txt1 | 1 | intact | presentes | intact (서울.txt1) | intact, contenu exact | contenu identique aux secteurs d'origine |
| گردو.txt1 | 1 | intact | presentes | intact (گردو.txt1) | intact, contenu exact | contenu identique aux secteurs d'origine |
| חומוס.txt1 | 1 | intact | presentes | intact (חומוס.txt1) | intact, contenu exact | contenu identique aux secteurs d'origine |
| ينطاج.txt1 | 1 | intact | presentes | intact (طاجين.txt1) * | intact, contenu exact | contenu identique aux secteurs d'origine |
| чай.txt1 | 1 | intact | presentes | intact (чай.txt1) | intact, contenu exact | contenu identique aux secteurs d'origine |
| ミツビシ.txt1 | 1 | intact | presentes | intact (ミツビシ.txt1) | intact, contenu exact | contenu identique aux secteurs d'origine |
| みつびし.txt1 | 1 | intact | presentes | intact (みつびし.txt1) | intact, contenu exact | contenu identique aux secteurs d'origine |
| Gefäß.txt1 | 1 | intact | presentes | intact (Gefäß.txt1) | intact, contenu exact | contenu identique aux secteurs d'origine |
| 北京.txt1 | 1 | intact | presentes | intact (北京.txt1) | intact, contenu exact | contenu identique aux secteurs d'origine |
| 東京.txt1 | 1 | intact | presentes | intact (東京.txt1) | intact, contenu exact | contenu identique aux secteurs d'origine |
| नान.txt2 | 2 | intact | presentes | intact (नान.txt2) | intact, contenu exact | contenu identique aux secteurs d'origine |
| پکوڑا.txt2 | 2 | intact | presentes | intact (پکوڑا.txt2) | intact, contenu exact | contenu identique aux secteurs d'origine |
| 서울.txt2 | 2 | intact | presentes | intact (서울.txt2) | intact, contenu exact | contenu identique aux secteurs d'origine |
| گردو.txt2 | 2 | intact | presentes | intact (گردو.txt2) | intact, contenu exact | contenu identique aux secteurs d'origine |
| חומוס.txt2 | 2 | intact | presentes | intact (חומוס.txt2) | intact, contenu exact | contenu identique aux secteurs d'origine |
| ينطاج.txt2 | 2 | intact | presentes | intact (طاجين.txt2) * | intact, contenu exact | contenu identique aux secteurs d'origine |
| чай.txt2 | 2 | intact | presentes | intact (чай.txt2) | intact, contenu exact | contenu identique aux secteurs d'origine |
| ミツビシ.txt2 | 2 | intact | presentes | intact (ミツビシ.txt2) | intact, contenu exact | contenu identique aux secteurs d'origine |
| みつびし.txt2 | 2 | intact | presentes | intact (みつびし.txt2) | intact, contenu exact | contenu identique aux secteurs d'origine |
| Gefäß.txt2 | 2 | intact | presentes | intact (Gefäß.txt2) | intact, contenu exact | contenu identique aux secteurs d'origine |
| 北京.txt2 | 2 | intact | presentes | intact (北京.txt2) | intact, contenu exact | contenu identique aux secteurs d'origine |
| 東京.txt2 | 2 | intact | presentes | intact (東京.txt2) | intact, contenu exact | contenu identique aux secteurs d'origine |
| नान.txt3 | 3 | intact | presentes | intact (नान.txt3) | intact, contenu exact | contenu identique aux secteurs d'origine |
| پکوڑا.txt3 | 3 | intact | presentes | intact (پکوڑا.txt3) | intact, contenu exact | contenu identique aux secteurs d'origine |
| 서울.txt3 | 3 | intact | presentes | intact (서울.txt3) | intact, contenu exact | contenu identique aux secteurs d'origine |
| گردو.txt3 | 3 | intact | presentes | intact (گردو.txt3) | intact, contenu exact | contenu identique aux secteurs d'origine |
| חומוס.txt3 | 3 | intact | presentes | intact (חומוס.txt3) | intact, contenu exact | contenu identique aux secteurs d'origine |
| ينطاج.txt3 | 3 | intact | presentes | intact (طاجين.txt3) * | intact, contenu exact | contenu identique aux secteurs d'origine |
| чай.txt3 | 3 | intact | presentes | intact (чай.txt3) | intact, contenu exact | contenu identique aux secteurs d'origine |
| ミツビシ.txt3 | 3 | intact | presentes | intact (ミツビシ.txt3) | intact, contenu exact | contenu identique aux secteurs d'origine |
| みつびし.txt3 | 3 | intact | presentes | intact (みつびし.txt3) | intact, contenu exact | contenu identique aux secteurs d'origine |
| Gefäß.txt3 | 3 | intact | presentes | intact (Gefäß.txt3) | intact, contenu exact | contenu identique aux secteurs d'origine |
| 北京.txt3 | 3 | intact | presentes | intact (北京.txt3) | intact, contenu exact | contenu identique aux secteurs d'origine |
| 東京.txt3 | 3 | intact | presentes | intact (東京.txt3) | intact, contenu exact | contenu identique aux secteurs d'origine |

## dfr-07-fat (DFR-07, section fat-07 du document NIST)

Partitions : 3 vues par ARGUS, 3 selon le NIST. Image intacte après traitement : oui. Durées : {'enregistrement_s': 4.7, 'analyse_s': 4.2, 'recuperation_s': 3.8}. Autres supprimés listés par ARGUS : aucun.

| Fichier | Part. | Attendu | Métadonnées (NIST) | ARGUS | Verdict | Motif |
| --- | --- | --- | --- | --- | --- | --- |
| XBEID.TXT | 1 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| XCAPH.TXT | 1 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| XDUBHE.TXT | 1 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| XFURUD.TXT | 1 | intact | presentes | intact (_FURUD.TXT) | intact, contenu exact | contenu identique aux secteurs d'origine |
| Graffias.TXT | 1 | intact | presentes | intact (Graffias.TXT) | intact, contenu exact | contenu identique aux secteurs d'origine |
| Betelgeuse.txt | 2 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| Capella.txt | 2 | ecrase | presentes | metadonnees_seules (_APELLA.TXT) | non intact (juste) | 8 bloc(s) sur 8 sont aussi désignés par « Fomalhaut.TXT », supprimé(s) plus récemment : ils contiennent leurs données, pas celles de ce fichier. |
| Deneb.txt | 2 | ecrase | presentes | metadonnees_seules (Deneb.txt) | non intact (juste) | 8 bloc(s) sur 8 sont aussi désignés par « Gemma.TXT », supprimé(s) plus récemment : ils contiennent leurs données, pas celles de ce fichier. |
| Fomalhaut.TXT | 2 | intact | presentes | intact (Fomalhaut.TXT) | intact, contenu exact | contenu identique aux secteurs d'origine |
| Gemma.TXT | 2 | intact | presentes | intact (Gemma.TXT) | intact, contenu exact | contenu identique aux secteurs d'origine |
| Bellatrix.txt | 3 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| Canopus.txt | 3 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| Denebola.TXT | 3 | ecrase | presentes | metadonnees_seules (_ENEBOLA.TXT) | non intact (juste) | 8 bloc(s) sur 8 sont aussi désignés par « Giauzar.txt », supprimé(s) plus récemment : ils contiennent leurs données, pas celles de ce fichier. |
| FumAlSamakah.txt | 3 | intact | presentes | intact (FumAlSamakah.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| Giauzar.txt | 3 | intact | presentes | intact (Giauzar.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |

## dfr-01-ntfs (DFR-01, section ntfs-01 du document NIST)

Partitions : 1 vues par ARGUS, 1 selon le NIST. Image intacte après traitement : oui. Durées : {'enregistrement_s': 3.2, 'analyse_s': 3.3, 'recuperation_s': 5.2}. Autres supprimés listés par ARGUS : {'metadonnees_seules': 9}.

| Fichier | Part. | Attendu | Métadonnées (NIST) | ARGUS | Verdict | Motif |
| --- | --- | --- | --- | --- | --- | --- |
| Bunda.txt | 1 | intact | presentes | intact (Bunda.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |

Erreurs signalées par ARGUS : NTFS / exFAT (0x07) / $BadClus:$Bad : TSK ne restitue plus rien à partir de l'octet 0 sur 300482560

## dfr-04-ntfs (DFR-04, section ntfs-04 du document NIST)

Partitions : 1 vues par ARGUS, 1 selon le NIST. Image intacte après traitement : oui. Durées : {'enregistrement_s': 4.1, 'analyse_s': 2.5, 'recuperation_s': 3.9}. Autres supprimés listés par ARGUS : {'metadonnees_seules': 1}.

| Fichier | Part. | Attendu | Métadonnées (NIST) | ARGUS | Verdict | Motif |
| --- | --- | --- | --- | --- | --- | --- |
| नान.txt | 1 | intact | absentes | intact (नान.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| پکوڑا.txt | 1 | intact | absentes | intact (پکوڑا.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| 서울.txt | 1 | intact | absentes | intact (서울.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| گردو.txt | 1 | intact | absentes | intact (گردو.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| חומוס.txt | 1 | intact | absentes | intact (חומוס.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| ينطاج.txt | 1 | intact | absentes | intact (طاجين.txt) * | intact, contenu exact | contenu identique aux secteurs d'origine |
| чай.txt | 1 | intact | absentes | intact (чай.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| ミツビシ.txt | 1 | intact | absentes | intact (ミツビシ.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| みつびし.txt | 1 | intact | absentes | intact (みつびし.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| Gefäß.txt | 1 | intact | absentes | intact (Gefäß.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| 北京.txt | 1 | intact | absentes | intact (北京.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| 東京.txt | 1 | intact | absentes | intact (東京.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |

Erreurs signalées par ARGUS : NTFS / exFAT (0x07) / $BadClus:$Bad : TSK ne restitue plus rien à partir de l'octet 0 sur 209714688

## dfr-07-ntfs (DFR-07, section ntfs-07 du document NIST)

Partitions : 1 vues par ARGUS, 1 selon le NIST. Image intacte après traitement : oui. Durées : {'enregistrement_s': 4.2, 'analyse_s': 3.8, 'recuperation_s': 2.4}. Autres supprimés listés par ARGUS : {'intact': 1}.

| Fichier | Part. | Attendu | Métadonnées (NIST) | ARGUS | Verdict | Motif |
| --- | --- | --- | --- | --- | --- | --- |
| Bunda.txt | 1 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| Castor.txt | 1 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| Duhr.TXT | 1 | ecrase | presentes | metadonnees_seules (Duhr.TXT) | non intact (juste) | 8 bloc(s) sur 8 sont aussi désignés par « Furud.txt », supprimé(s) plus récemment : ils contiennent leurs données, pas celles de ce fichier. |
| Furud.txt | 1 | intact | presentes | intact (Furud.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
| Grumium.txt | 1 | ecrase | presentes | metadonnees_seules (Grumium.txt) | non intact (juste) | Seul le nom subsiste : l'entrée de métadonnées est introuvable. |

Erreurs signalées par ARGUS : NTFS / exFAT (0x07) / $BadClus:$Bad : TSK ne restitue plus rien à partir de l'octet 0 sur 1070595584

## dfr-01-ext (DFR-01, section ext-01 du document NIST)

Partitions : 3 vues par ARGUS, 3 selon le NIST. Image intacte après traitement : oui. Durées : {'enregistrement_s': 2.6, 'analyse_s': 2.5, 'recuperation_s': 9.8}. Autres supprimés listés par ARGUS : aucun.

| Fichier | Part. | Attendu | Métadonnées (NIST) | ARGUS | Verdict | Motif |
| --- | --- | --- | --- | --- | --- | --- |
| Bellatrix.txt | 1 | intact | presentes | metadonnees_seules (Bellatrix.txt) | intact sous une entrée orpheline | contenu retrouvé intact sous l'entrée « $OrphanFiles/OrphanFile-13 » ; sous son nom, ARGUS dit « metadonnees_seules » (lien nom–métadonnées effacé) |
| Bunda.txt | 2 | intact | presentes | metadonnees_seules (Bunda.txt) | manqué | Taille nulle dans les métadonnées : aucun contenu à relire. |
| Botein.txt | 3 | intact | presentes | metadonnees_seules (Botein.txt) | manqué | Taille nulle dans les métadonnées : aucun contenu à relire. |

## dfr-07-ext (DFR-07, section ext-07 du document NIST)

Partitions : 3 vues par ARGUS, 3 selon le NIST. Image intacte après traitement : oui. Durées : {'enregistrement_s': 3.5, 'analyse_s': 135.5, 'recuperation_s': 261.0}. Autres supprimés listés par ARGUS : {'metadonnees_seules': 1}.

| Fichier | Part. | Attendu | Métadonnées (NIST) | ARGUS | Verdict | Motif |
| --- | --- | --- | --- | --- | --- | --- |
| Bellatrix.txt | 1 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| Canopus.txt | 1 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| Denebola.TXT | 1 | ecrase | presentes | metadonnees_seules (Denebola.TXT) | non intact (juste) | Seul le nom subsiste : l'entrée de métadonnées est introuvable. |
| FumAlSamakah.txt | 1 | intact | presentes | metadonnees_seules (FumAlSamakah.txt) | intact sous une entrée orpheline | contenu retrouvé intact sous l'entrée « $OrphanFiles/OrphanFile-13 » ; sous son nom, ARGUS dit « metadonnees_seules » (lien nom–métadonnées effacé) |
| Giauzar.txt | 1 | intact | presentes | metadonnees_seules (Giauzar.txt) | intact sous une entrée orpheline | contenu retrouvé intact sous l'entrée « $OrphanFiles/OrphanFile-14 » ; sous son nom, ARGUS dit « metadonnees_seules » (lien nom–métadonnées effacé) |
| Bunda.txt | 2 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| Castor.txt | 2 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| Duhr.TXT | 2 | ecrase | presentes | metadonnees_seules (Duhr.TXT) | non intact (juste) | Taille nulle dans les métadonnées : aucun contenu à relire. |
| Furud.txt | 2 | intact | presentes | metadonnees_seules (Furud.txt) | manqué | Taille nulle dans les métadonnées : aucun contenu à relire. |
| Grumium.txt | 2 | intact | presentes | metadonnees_seules (Grumium.txt) | manqué | Taille nulle dans les métadonnées : aucun contenu à relire. |
| Botein.txt | 3 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| Chort.txt | 3 | ecrase | absentes | — | introuvable (attendu) | entrée disparue, comme l'indique le NIST |
| Diadem.TXT | 3 | partiel | presentes | metadonnees_seules (Diadem.TXT) | non intact (juste) | Taille nulle dans les métadonnées : aucun contenu à relire. |
| fornax.txt | 3 | intact | presentes | metadonnees_seules (fornax.txt) | manqué | Taille nulle dans les métadonnées : aucun contenu à relire. |
| Gomeisa.txt | 3 | intact | presentes | metadonnees_seules (Gomeisa.txt) | manqué | Taille nulle dans les métadonnées : aucun contenu à relire. |

## dfr-01-xfat (DFR-01, section xfat-01 du document NIST)

Partitions : 1 vues par ARGUS, 1 selon le NIST. Image intacte après traitement : oui. Durées : {'enregistrement_s': 0.2, 'analyse_s': 0.2, 'recuperation_s': 0.8}. Autres supprimés listés par ARGUS : {'metadonnees_seules': 1, 'intact': 2}.

| Fichier | Part. | Attendu | Métadonnées (NIST) | ARGUS | Verdict | Motif |
| --- | --- | --- | --- | --- | --- | --- |
| Betelgeuse.txt | 1 | intact | presentes | intact (Betelgeuse.txt) | intact, contenu exact | contenu identique aux secteurs d'origine |
