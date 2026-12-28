# Interview preparation: SOC Log Analyzer

A study guide for explaining this project. Keep the code open next to it and find every part that is mentioned.

## 1. What problem does it solve?

Linux login logs are long, and the few lines that show a break-in are easy to miss. This tool finds them in the browser and explains what to do.

## 2. Why did I build it?

Write this answer in your own words, because an interviewer will notice a memorized one. Two honest starting points: why start with login logs? What did you learn from the bugs described in question 10?

## 3. How does the architecture work?

The page passes the log text to `analyze()` in `analyzer.js`. Each line becomes a small object, the rules run over the objects, and `app.js` shows the findings. Nothing is uploaded.

## 4. Important components

- **`analyzer.js`** Parsing and detection. It contains no page code, so Node.js can test it.
- **`app.js`** Buttons, tables and the CSV download.
- **`dom.js`** Adds text to the page safely.
- **`test.js`** Tests, including the audit regressions.

## 5. Important functions

- **`parseTime()`** Reads classic syslog time and ISO time.
- **`parseLine()`** Turns a line into a failure, login, new account or sudo object.
- **`busiest()`** Finds the time window with the most failures, using two positions that only move forward.
- **`analyze()`** Groups failures per address, applies the rules and sorts by severity.

## 6. Detection logic

Five failures from one address within 10 minutes is brute force. If four or more accounts were tried, it is called spraying. Every successful login is compared with the failures from the same address in the hour before.

## 7. Technologies and reasons

- **JavaScript without libraries:** Runs anywhere and has no dependencies to update.
- **Node.js test runner:** Built in, so tests need no installation.
- **GitHub Pages:** Free hosting for static pages.

## 8. Which security problems does it address?

It helps to find brute force, password spraying, stolen accounts, risky root logins and unexpected accounts. The page itself avoids XSS, and the CSV export avoids formula injection.

## 9. Limitations

- Only OpenSSH, sudo and useradd entries
- Slow or distributed attacks are missed
- Logs without a year can be sorted wrongly around New Year
- It cannot tell a forgetful user from an attacker

## 10. What would I improve next?

Compare results with a public log collection, and add systemd-logind and failed sudo entries.

## 11. Ten interview questions

**1. What does T1110.003 mean?**

It is the MITRE ATT&CK number for password spraying. T1110 is brute force in general and .003 is the variant.

**2. Why is a success after failures the most serious finding?**

Failures show that someone tried. A success shows that it may have worked.

**3. Why a sliding window and not a daily count?**

Ten failures in a minute are suspicious. Ten failures in a day can be normal.

**4. What is the time cost of busiest()?**

It grows in line with the number of failures, because both positions only move forward.

**5. How does the page avoid XSS?**

It uses `textContent`, so a log line that contains HTML is shown as text.

**6. What is CSV formula injection?**

A cell that starts with `=` can run as a formula in a spreadsheet. The export puts a quote in front.

**7. How would you reduce false alarms?**

Lower the severity for known internal addresses, or check whether the user usually logs in from there.

**8. What would you do first after a high finding?**

Ask the account owner. If they did not log in, end the session, reset the password and review what happened next.

**9. Why does the tool run in the browser?**

Logs contain private data, and this way they never leave the computer.

**10. Tell me about a bug you fixed.**

An audit showed that a crafted user name could put a fake address into the results. The pattern took the first `from`, and now it takes the last one, which sshd writes. The audit also found that logins in the middle of an attack were missed.

## 12. Five changes to make yourself

1. Change `bruteFails` to 3 and find out which tests fail, and why.
2. Add a rule for failed sudo passwords.
3. Show the time between the first failure and the successful login.
4. Add a list of trusted addresses that lowers the severity.
5. Write a test for a log that crosses midnight.

Commit each change yourself, with a message that says what you changed and why.
