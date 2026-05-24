# SecureScan Architecture

```mermaid
flowchart TD
    Browser["Web Browser"] --> Flask["Flask Application (app.py)"]
    Flask --> Auth["Authentication Layer (Flask-Login)"]
    Flask --> ScanFlow["Scan Controller"]
    Flask --> Analytics["Analytics Controller"]
    Flask --> Errors["Error Handlers (404 / 500)"]
    Flask --> Logs["Rotating App Logs (logs/app.log)"]

    Auth --> DB["SQLite Database"]
    Analytics --> DB
    ScanFlow --> DB
    ScanFlow --> Headers["Header Scanner"]
    ScanFlow --> Ports["Port Scanner"]
    ScanFlow --> Vulns["OWASP Vulnerability Scanner"]
    ScanFlow --> Risk["Risk Engine"]
    ScanFlow --> PDF["PDF Report Generator"]

    Headers --> Target["Target Website"]
    Ports --> Target
    Vulns --> Target

    PDF --> Browser
```

## Component Notes

- `app.py` coordinates authentication, scan execution, report download, analytics, logging, and error handling.
- SQLite stores users and their per-user scan history.
- Scanner modules perform live analysis against the submitted target URL.
- The risk engine converts findings into a score, severity, and summary counts.
- PDF generation exports the latest authenticated scan into a downloadable report.
- The analytics page aggregates each user's saved scans into dashboard cards and Chart.js visualizations.
