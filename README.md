# ERP — Elyus Technologies

A boutique ERP application with server-side JSON persistence. The web interface uses a Vercel Node.js Function, and ERP data is stored in a private `erp/data.json` file in Vercel Blob. No MySQL database is used.

## Project files

- `index.html` — ERP interface.
- `api/erp.js` — authentication, branch management, and JSON read/write API.
- `package.json` — Node.js dependencies.
- `.env.example` — local environment variable template.

## Deploy to Vercel

1. Create a **private** Blob store in the Vercel dashboard and connect it to this project. Vercel's Blob SDK uses the project's short-lived OIDC credentials when the store is connected.
2. Add `AUTH_SECRET` to the Vercel project's environment variables. Use a random secret that is at least 32 characters long.
3. Import this repository into Vercel and deploy it.
4. Open the deployed app and create the first administrator account.

The app writes its data to the private Blob object `erp/data.json`. That file contains branch records and password hashes, so it must stay in a **private** Blob store. The API uses conditional writes to reject updates if another request changed the JSON file first.

## User accounts

The first account created during setup is the administrator. After setup, new users can choose **Create a personal account** on the sign-in page and make their own user ID and password. Self-created accounts receive staff access to the default branch's shared ERP data.

For local development, create a Vercel Blob read/write token and set `BLOB_READ_WRITE_TOKEN` in your local environment. Never commit real tokens or `AUTH_SECRET` values to GitHub.

## Data migration

Before switching from the browser-only version, download its Backup & Restore JSON file. After deploying and creating the first administrator account, import the backup in the new app.

## Notes

- Vercel's function filesystem is not a durable storage location. This project uses Vercel Blob to keep the JSON file between deployments and function invocations.
- The HTML includes Elyus Technologies branding. Publish and use it only if you have the rights to the source and brand.
