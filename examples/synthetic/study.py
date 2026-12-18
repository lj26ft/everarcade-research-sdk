# Synthetic demonstration, no external data or network.
from pathlib import Path
values=[int(x) for x in Path(__file__).with_name("values.txt").read_text().splitlines()]
print(sum(values))
