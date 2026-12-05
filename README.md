# ARGUS

Démonstrateur d'une plateforme d'investigation numérique : dossiers d'enquête,
preuves avec chaîne de conservation, analyse disque, récupération, chronologie
et rapports, sous Windows et Linux.

## Démarrer

```
uv sync
uv run pytest -v -rs
```

Les images de test ne sont pas versionnées : elles sont régénérées à chaque
exécution des tests, à l'identique (`scripts/make_fat16_image.py`). Les E01 de
référence sont produits sous Linux par `ewfacquire` (`scripts/make_ewf_images.sh`),
automatiquement dans la CI.

## Avancement

- Phase 0 — vérification technique : [docs/phase0.md](docs/phase0.md).
- Phase 1 — socle (comptes, habilitations, dossiers, preuves, journal, CLI) : [docs/phase1.md](docs/phase1.md).
