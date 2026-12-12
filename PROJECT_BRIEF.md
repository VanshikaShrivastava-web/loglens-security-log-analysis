### **Project Overview**

**Case Study: LogLens**

Web server logs are the "black box" of internet traffic, containing evidence of every attack attempt. However, a single day's log can be millions of lines long. Analyzing this manually is impossible.

"LogLens" is a tool for SysAdmins. They upload a `.log` file, and the system parses it, runs it against a library of attack signatures, and outputs a clean dashboard showing "Who attacked you, how, and when."

As a **Security Software Engineer Intern**, you will build a **SIEM-lite** (Security Information and Event Management) tool. You will tackle challenges in **Text Processing** (parsing unstructured logs), **Threat Detection** (Regex signatures), and **Data Aggregation**.

---

### **Key Objectives & Technical Architecture**

#### **Phase 1: The Parser Engine**
*   **Format Support:** Support Common Log Format (CLF) used by Apache and Nginx.
*   **The Logic:** Read the file line-by-line. Use Regex to extract: `IP`, `Timestamp`, `Method` (GET/POST), `Path`, `Status Code`, `User Agent`.
*   **Performance:** A 500MB log file might crash the browser. 
    *   *Backend Processing:* Stream the file upload to the server. Process it in chunks (streams) rather than loading the whole file into RAM.

#### **Phase 2: The Threat Detection Engine**
*   **Attack Signatures:** You need a database of Regex patterns for known attacks.
    *   *SQL Injection:* `/' OR 1=1/`, `/UNION SELECT/`.
    *   *XSS:* `/<script>/`, `/javascript:/`.
    *   *Directory Traversal:* `/../../etc/passwd`.
    *   *Brute Force:* High frequency of `401 Unauthorized` responses from a single IP.
*   **Scoring:** Tag each log line: `severity: high`, `type: sql_injection`.

#### **Phase 3: Analysis Dashboard**
*   **Visuals:** 
    *   *Timeline:* A line chart showing "Attacks per Hour".
    *   *Geo-Map:* Where are the attacking IPs located? (Use a free GeoIP database like MaxMind).
    *   *Top Attackers:* A table of the most malicious IPs.

#### **Phase 4: Optimization & Async**
*   **Job Queues:** Parsing 1GB takes time. 
    *   *User Flow:* Upload $\rightarrow$ Get "Job ID" $\rightarrow$ Poll status $\rightarrow$ View Report.

---

### **Prerequisites**

*   **Languages:** Python (pandas/regex) or Node.js.
*   **Frontend:** React.js, Recharts.
*   **Backend:** Flask/Express.
*   **Tools:** Regex (Regular Expressions) - crucial skill.

---

### **Deliverables**

**1. The GitHub Repository**
*   **Parser Module:** Efficient log reading scripts.
*   **Signatures:** A JSON file containing the attack patterns.

**2. The Live Application**
*   Deployed.
*   **Sample Logs:** Provide a button "Load Demo Log" that processes a pre-loaded file containing attacks so the evaluator can see the dashboard populate.

**3. Performance Note**
*   Explain how you handled large files (streaming vs loading).

---

### **Project Timeline & Deadlines**

*   **Week 1: Parsing**
    *   *Goal:* Structure.
    *   *Tasks:* Build the File Upload API. Write the Regex to parse Apache/Nginx logs into JSON objects.

*   **Week 2: Detection Logic**
    *   *Goal:* Identification.
    *   *Tasks:* Build the Signature Database. Run the parsed logs against the signatures. Aggregation logic (count attacks by IP).

*   **Week 3: Visualization**
    *   *Goal:* The Dashboard.
    *   *Tasks:* Build the Frontend charts. Integrate GeoIP lookup to map IP addresses to countries.

*   **Week 4: Optimization**
    *   *Goal:* Scale.
    *   *Tasks:* Implement Async Job Queue (if dealing with large files). Add "Export Report" feature. Final Deployment.

## Resource-pack implementation notes
Pattern matches are indicators, not proof of successful compromise. Demo IP addresses are documentation-only and have no real geolocation. Use the explicit fictional map fixture or show Unknown. Threshold 3/60s is a teaching setting, not a production default.
