
#!/bin/bash

set -e

make

if [ "$#" -ne 4 ]; then
    echo "Использование: sudo ./run.sh ID ИНТЕРФЕЙС БАЙТЫ СЕКУНДЫ"
    exit 1
fi

sudo ./ring "$1" "$2" "$3" "$4"
