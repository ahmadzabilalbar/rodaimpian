# Roda Impian

A spinning colour wheel for up to 24 names. Each spin gives the person whose turn it is a colour. Every result is saved with its date and time.

Plain PHP and HTML. It has no database and no build step.

## Setup (XAMPP)

1. Put this folder in `htdocs`, for example `c:\xampp\htdocs\rodaimpian`.
2. Set the admin password:
   ```
   c:\xampp\php\php.exe set-password.php "your-password"
   ```
3. Open `http://localhost/rodaimpian/`.

The server creates everything else in `data/` when it first runs. Browsers can't open that folder because of `data/.htaccess`.

## Modes

- **Mod ujian (test):** anyone can set up names and colours and spin.
- **Mod acara (event):** only the admin can set up or spin. Everyone else sees the results live: their wheel spins to the same colour.

Log in with the key icon at the top right. Switch modes with the padlock icon.

## Files

| File | Purpose |
|---|---|
| `index.html` | The page: the wheel, the name list, the records and the admin controls |
| `api.php` | Saves and checks every change, and handles admin login |
| `set-password.php` | Sets the admin password. It works from the command line only. |
| `data/records.json` | Names, results, settings and the activity log. Not in git. |
| `data/admin.json` | The admin password hash. Not in git. |
