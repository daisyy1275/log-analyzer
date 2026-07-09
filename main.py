
with open("logs/sample.log") as file:
    lines = file.readlines()
count = 0
entry_count = 0
sucess = 0
fail = 0
invalid = {}
user_failure = {}
ip_failure = {}
success_by_user = {}
flagged = []
success_by_ip = {}
failure = ["AUTH_FAILURE", "LOGIN_FAILED", "INVALID_LOGIN"]
for line in lines:
    if line.strip() == "":
        continue
    newline = line.split(" ")
    for item in newline:
        if item.startswith("user="):
          user = item.split("=")[1]
        elif item.startswith("ip="):
          ip = item.split("=")[1]
        elif item.startswith("action="):
           action = item.split("=")[1].strip()

    if action.endswith("SUCCESS"):
        sucess += 1
        if user not in success_by_user:
            success_by_user[user] = 0
        success_by_user[user] += 1
        if ip not in success_by_ip:
          success_by_ip[ip] = 0
        success_by_ip[ip] += 1
    if action in failure :
        fail += 1
        print(action)
    if len(newline) > 1:
        entry_count += 1
    if action not in invalid and action in failure:
        invalid[action] = 0
    if action == failure[0]:
        invalid[action] += 1
    elif action == failure[1]:
         invalid[action] += 1
    elif action == failure[2]:
         invalid[action] += 1
    if user not in user_failure and action in failure:
        user_failure[user] = 0

    if user in user_failure and action in failure:
        user_failure[user] += 1

    if ip not in ip_failure and action in failure:
        ip_failure[ip] = 0
    if ip in ip_failure and action in failure:
        ip_failure[ip] += 1
    
for uname, count in user_failure.items():
    success_count  = success_by_user.get(uname, 0)
    ratio = count / (count + success_count)
    if count >= 3 and ratio >= 0.8:
        flagged.append(uname)
    print(str(ratio) + " " + uname)

flagged_ips = []
for ip_addr, count in ip_failure.items():
    success_count = success_by_ip.get(ip_addr, 0)
    ratio = count / (count + success_count)
    print(str(ratio) + " " + ip_addr)
    if count >= 3 and ratio >= 0.8:
        flagged_ips.append(ip_addr)

print(flagged_ips)


print(flagged)
    #print("User: " + user + " | ip: " + ip + " | action: " +action)