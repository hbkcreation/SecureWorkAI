# Automatic local backups

Disabled on a fresh database and after recovery. Choose an interval of 1 to 8760 hours and enable scheduling as an administrator. The first job is due immediately. A single worker starts on the first database sign-in and checks every minute until desktop exit. A missed deadline triggers one snapshot. A successful manual or scheduled snapshot resets the deadline. Scheduled failure records the error class and retries after 15 minutes. No catch-up burst occurs.

Close waits for a running operation. A crash can leave a partial file or missing manifest. Such copies are ignored. Inspect them offline before deciding how to dispose of them. This scheduler cannot run while the desktop is closed. Local backups share disk failure risk with the original.
