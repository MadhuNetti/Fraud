import pandas as pd

df = pd.read_excel("C:\\Users\\nettimad\\Downloads\\res.csv.xls")   # real Excel read
df.to_csv("C:\\Users\\nettimad\\Downloads\\output.csv", index=False)