Warning: fs was declared with const; use let for reassignable variables.
# ERP — Elyus Technologies

The existing single-file boutique ERP interface now uses a Vercel Node.js Function and a MySQL-compatible database. ERP records are stored in MySQL; the browser only keeps display preferences and the HTTP-only sign-in cookie.

## Files

- `index.html` — ERP interface.
- `api/erp.js` — Vercel Function for setup, sign-in, branches, and database writes.
- `schema.sql` — tables for the app and its MySQL JSON snapshots.

Each branch's current ERP state is stored as one JSON document in the MySQL `erp_branches` table, with a revision number for conflict detection. This keeps the existing app data model intact while moving persistence to MySQL.

## Before deploying

The HTML contains a copyright notice for Elyus Technologies. Publish this project only if you have the right to share the source and brand.

## Vercel and MySQL setup

1. Create a MySQL database, or connect a MySQL-compatible provider such as TiDB Cloud through Vercel Marketplace. Vercel runs the site and API; the database is a separate managed service.
2. Import `schema.sql` into that database.
3. Import this folder into a Vercel project. The function is `api/erp.js`; the `mysql2` dependency is declared in `package.json`.
4. Add these environment variables in Vercel Project Settings → Environment Variables:
   - `DB_HOST`
   - `DB_PORT` (usually `3306`)
   - `DB_USER`
   - `DB_PASSWORD`
   - `DB_NAME`
   - `DB_SSL` (`true` for hosted databases)
   - `AUTH_SECRET` (a random secret with at least 32 characters)
5. Redeploy after adding variables. Open the deployed site and create the first administrator account. Do not put database credentials or `AUTH_SECRET` in GitHub.

Vercel's official Functions support includes Node.js; PHP is only available through a community runtime. This project uses Node.js for the Vercel API.

## Existing browser data

Before replacing the browser-only version, download its Backup & Restore JSON backup. After deploying and creating the first administrator, import that backup in the new app.
