import csv
import math

def entropy(payload):
    if len(payload) == 0:
        return 0
    result = 0
    for char in set(payload):           # "set" donne les caractères uniques d'un texte
        p = payload.count(char) / len(payload)
        result += -p * math.log2(p)
    return result

def extract_features(payload):
    length = len(payload)
    has_script = int("<script" in payload)          # "int" converti true en 1 et fale en 0 
    has_img = int("<img" in payload)
    has_iframe = int("<iframe" in payload)
    has_onerror = int("onerror" in payload)
    has_onload = int("onload" in payload)
    has_alert = int("alert" in payload)
    has_eval = int("eval" in payload)
    has_javascript = int("javascript:" in payload)
    num_lt = (payload.count("<"))
    num_gt = (payload.count(">"))
    entropy_value = entropy(payload)
    has_svg = int("<svg" in payload)
    has_body = int("<body" in payload)
    has_input = int("<input" in payload)
    has_onclick = int("onclick" in payload)
    has_onmouseover = int("onmouseover" in payload)
    has_onfocus = int("onfocus" in payload)
    has_confirm = int("confirm" in payload)
    has_prompt = int("prompt" in payload)
    has_fetch = int("fetch" in payload)
    has_cookie = int("cookie" in payload)
    return [length, has_script, has_img, has_iframe, has_onerror, has_onload, has_alert, has_eval, has_javascript, num_lt, num_gt, entropy_value, has_svg, has_body, has_input, has_onclick, has_onmouseover, has_onfocus, has_confirm, has_prompt, has_fetch, has_cookie]

malicious_payloads = []
file = open("malicious.txt", "r")
for row in file:
    malicious_payloads.append(row.strip())
file.close()

benign_payloads = []
file2 = open("benign.txt", "r")
for row in file2:
    benign_payloads.append(row.strip())
file2.close()    

data = []
for row in malicious_payloads:
    data.append((row, 1))

for row in benign_payloads:
    data.append((row, 0))

    
with open("data.csv", "w", newline="", encoding="utf-8") as file:
    writer = csv.writer(file, quoting=csv.QUOTE_ALL)

    writer.writerow(("payload", "is_malicious", "length", "has_script", "has_img", "has_iframe", "has_onerror", "has_onload", "has_alert", "has_eval", "has_javascript", "num_lt", "num_gt", "entropy", "has_svg", "has_body", "has_input", "has_onclick", "has_onmouseover", "has_onfocus", "has_confirm", "has_prompt", "has_fetch", "has_cookie"))
    for row in data:
        features = extract_features(row[0])
        writer.writerow(row + tuple(features))


