MIN_FAILURES = 3
RATIO_LIMIT = 0.8
HIGH_FAILURES = 5
HIGH_RATIO = 0.5

def print_report(entry_count, success, fail,
                 user_failure, success_by_user,
                 ip_failure, success_by_ip,
                 flagged, flagged_ips):
    #summary of login activity and suspicious findings


    print("=" * 50)
    print("SECURITY LOG ANALYSIS REPORT")
    print("=" * 50)
    print(f"Total log entries processed: {entry_count}")
    print(f"Successful logins: {success}")
    print(f"Failed logins: {fail}")
    print()
    
    #failure count and ratio per user
    print("-- Per-User Failure Summary --")
    for uname, count in user_failure.items():
        success_count = success_by_user.get(uname, 0)
        ratio = count / (count + success_count)
        percent = round(ratio * 100, 1)
        success_word = "success" if success_count == 1 else "successes"
        print(f"{uname:<8}: {count} failures, {success_count} {success_word}, {percent}% failure rate")
    print()
    # users that got flagged as suspicous 
    print("-- Suspicious Activity Detected --")
    for uname in flagged:
        count = user_failure[uname]
        success_count = success_by_user.get(uname, 0)
        ratio = count / (count + success_count)
        percent = round(ratio * 100, 1)
        print(f" {uname:<8} — {count} failures, {percent}% failure rate")
    print()
    #ips that got flagged as suspicous
    print("-- Suspicious IPs Detected --")
    for ip_addr in flagged_ips:
        count = ip_failure[ip_addr]
        success_count = success_by_ip.get(ip_addr, 0)
        ratio = count / (count + success_count)
        percent = round(ratio * 100, 1)
        print(f" {ip_addr:<15} — {count} failures, {percent}% failure rate")

    print("=" * 50)


with open("logs/sample.log") as file:
    lines = file.readlines()
entry_count = 0
success = 0
fail = 0
invalid = {}
user_failure = {}
ip_failure = {}
success_by_user = {}
flagged = []
success_by_ip = {}
failure = ["AUTH_FAILURE", "LOGIN_FAILED", "INVALID_LOGIN"]



#going through log line by line
#extracting the data and cleaning it up
for line in lines:
    if line.strip() == "":
        continue
    user = None
    ip = None
    action = None
    newline = line.split(" ")
    for item in newline:
        if item.startswith("user="):
          user = item.split("=")[1].strip()
        elif item.startswith("ip="):
          ip = item.split("=")[1].strip()
        elif item.startswith("action="):
           action = item.split("=")[1].strip().upper()

    if user is None or ip is None or action is None:
        continue
    #if successful login, update overall count
    #also updates per-user/per-ip success count
    if action.endswith("SUCCESS"):
        success += 1
        success_by_user[user] = success_by_user.get(user, 0) + 1
        success_by_ip[ip] = success_by_ip.get(ip, 0) + 1

    
    #if the line has a failure action that is known, the count goes up
    #per-user/per-ip failure counts
    elif action in failure:
        fail += 1
        invalid[action] = invalid.get(action, 0) + 1
        user_failure[user] = user_failure.get(user, 0) + 1
        ip_failure[ip] = ip_failure.get(ip, 0) + 1
    
    #counts the ammount of entries
    if len(newline) > 1:
        entry_count += 1

#flag a users as suspicious if and only if they have a high
#number of failures and most of their attempts failed (0.8 plus ratio)
#used both ratio and failed number together because someone can have 
#a lot of failures but also a lot of successes so if 
#i used used only the failed count i could wrongfully flag someone 
for uname, count in user_failure.items():
    success_count  = success_by_user.get(uname, 0)
    #calcualting the ratio of failures/successes
    ratio = count / (count + success_count)
    if (count >= HIGH_FAILURES and ratio >= HIGH_RATIO) or (count >= MIN_FAILURES and ratio >= RATIO_LIMIT):    
        flagged.append(uname)

#same as flag user but just with ip
flagged_ips = []

for ip_addr, count in ip_failure.items():
    success_count = success_by_ip.get(ip_addr, 0)
    ratio = count / (count + success_count)
    if (count >= HIGH_FAILURES and ratio >= HIGH_RATIO) or (count >= MIN_FAILURES and ratio >= RATIO_LIMIT):
        flagged_ips.append(ip_addr)


print_report(
    entry_count, success, fail,
    user_failure, success_by_user,
    ip_failure, success_by_ip,
    flagged, flagged_ips
)
    