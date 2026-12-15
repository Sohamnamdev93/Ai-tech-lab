# AI TechLab – Supabase Authentication & Lifetime Payment Setup Guide

## 1. Create Your Supabase Project
1. Go to [supabase.com](https://supabase.com) and create a new project.
2. Open **SQL Editor** in your Supabase dashboard, paste the entire contents of `supabase_schema.sql`, and click **Run**.
   - This creates `profiles`, `payments`, `membership`, and `site_settings` tables.
   - Enables **Row Level Security (RLS)** on every table.
   - Creates secure server-side RPC functions (`submit_payment_request`, `admin_approve_payment`, `admin_reject_payment`, `admin_revoke_access`).
   - Creates the private `payment-screenshots` storage bucket and public `site-assets` bucket for the admin's fixed UPI QR code.

## 2. Connect Your Frontend (`ai_techlab_thumbnail_prompt_generator.html`)
Open `ai_techlab_thumbnail_prompt_generator.html` in any code editor and find `SUPABASE_CONFIG` near the top of the `<script>` tag:

```js
const SUPABASE_CONFIG = {
  url: 'https://YOUR_PROJECT_ID.supabase.co',
  anonKey: 'YOUR_SUPABASE_ANON_KEY',
};
```

- Copy **Project URL** and **anon public key** from **Supabase Dashboard -> Project Settings -> API**.
- **Never** paste your `service_role` key into the HTML/JS file.

## 3. Configure Authentication Redirects
In **Supabase Dashboard -> Authentication -> URL Configuration**:
- Add your website URL to **Site URL** and **Redirect URLs** so Password Reset links redirect back to your app cleanly.

## 4. Create Your First Admin Account
1. Sign up normally on your AI TechLab website with your admin email.
2. In **Supabase Dashboard -> SQL Editor**, run:
   ```sql
   update public.profiles
   set role = 'admin'
   where email = 'your-admin-email@example.com';
   ```
3. Log out and log back in. You will now see the **Admin Dashboard** tab in the navbar, where you can:
   - Upload your fixed **UPI QR Code** and set your **UPI ID** & **One-Time Payment Amount**.
   - View all registered users, pending payment screenshots, and UTR numbers.
   - Approve, Reject, or Revoke lifetime access.

## 5. Security Guarantees
- **No client-side activation**: Users cannot unlock the Thumbnail Generator by editing `localStorage`, URL parameters, or JavaScript. `membership.access_status` is enforced by PostgreSQL RLS and `SECURITY DEFINER` RPCs.
- **Unique UTR numbers**: `payments.utr_number` has a `UNIQUE` constraint to prevent duplicate transaction submissions.
- **Private screenshots**: Payment screenshots are stored in a private bucket accessible only to the uploading user and verified admins via signed URLs.
