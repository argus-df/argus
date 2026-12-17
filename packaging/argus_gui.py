"""Point d'entrée de l'exécutable `argus-df-gui` (sans console sous Windows)."""

import sys

from argus.gui.app import main

if __name__ == "__main__":
    sys.exit(main())
