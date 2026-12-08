import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const SUPABASE_URL = Deno.env.get("SUPABASE_URL")!;
const SUPABASE_ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY")!;
const SUPABASE_SERVICE_ROLE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
const APP_REDIRECT_URL = Deno.env.get("APP_REDIRECT_URL") || undefined;

const allowedRoles = new Set([
  "RM", "SRM", "SM", "accessories_manager",
  "accessories_general_manager", "CA", "MD", "admin",
]);

type ImportUser = {
  full_name: string;
  email: string;
  role: string;
  manager_email?: string;
};

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function makeTemporaryPassword(length = 14) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => chars[b % chars.length]).join("");
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  try {
    const authHeader = req.headers.get("Authorization");
    if (!authHeader) return json({ error: "Missing Authorization header" }, 401);

    const userClient = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
      global: { headers: { Authorization: authHeader } },
      auth: { persistSession: false, autoRefreshToken: false },
    });
    const { data: authData, error: authError } = await userClient.auth.getUser();
    if (authError || !authData.user) return json({ error: "Invalid or expired admin session" }, 401);

    const adminClient = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
    const { data: callerProfile, error: callerError } = await adminClient
      .from("profiles")
      .select("role,is_active")
      .eq("id", authData.user.id)
      .maybeSingle();
    if (callerError) throw callerError;
    if (!callerProfile || String(callerProfile.role).toLowerCase() !== "admin" || callerProfile.is_active === false) {
      return json({ error: "Admin access only" }, 403);
    }

    const body = await req.json();
    if (!Array.isArray(body.users) || body.users.length === 0) {
      return json({ error: "Please provide a non-empty users array" }, 400);
    }
    if (body.users.length > 100) return json({ error: "Maximum 100 users per import" }, 400);

    const users: ImportUser[] = body.users.map((u: any) => ({
      full_name: String(u.full_name || "").trim(),
      email: String(u.email || "").trim().toLowerCase(),
      role: String(u.role || "").trim(),
      manager_email: String(u.manager_email || "").trim().toLowerCase(),
    }));

    const seen = new Set<string>();
    for (let i = 0; i < users.length; i++) {
      const u = users[i];
      if (!u.full_name || !u.email || !u.role) return json({ error: `Row ${i + 2}: Full Name, Email and Role are required` }, 400);
      if (!/^\S+@\S+\.\S+$/.test(u.email)) return json({ error: `Row ${i + 2}: Invalid email ${u.email}` }, 400);
      if (!allowedRoles.has(u.role)) return json({ error: `Row ${i + 2}: Invalid role ${u.role}` }, 400);
      if (seen.has(u.email)) return json({ error: `Duplicate email in Excel: ${u.email}` }, 400);
      seen.add(u.email);
      if ((u.role === "RM" || u.role === "SRM") && !u.manager_email) return json({ error: `Row ${i + 2}: Manager Email is required for ${u.role}` }, 400);
      if (u.role !== "RM" && u.role !== "SRM" && u.manager_email) return json({ error: `Row ${i + 2}: Manager Email must be blank for ${u.role}` }, 400);
    }

    // Process managers before their direct reports: SM -> SRM -> RM.
    const rank = (role: string) => role === "SM" ? 0 : role === "SRM" ? 1 : role === "RM" ? 2 : 3;
    const ordered = users.map((u, index) => ({ ...u, originalIndex: index })).sort((a, b) => rank(a.role) - rank(b.role) || a.originalIndex - b.originalIndex);
    const results: any[] = [];

    for (const u of ordered) {
      let createdUserId: string | null = null;
      try {
        let managerId: string | null = null;
        if (u.role === "RM" || u.role === "SRM") {
          const requiredManagerRole = u.role === "RM" ? "SRM" : "SM";
          const { data: manager, error: managerError } = await adminClient
            .from("profiles")
            .select("id,role,email")
            .ilike("email", u.manager_email!)
            .maybeSingle();
          if (managerError) throw managerError;
          if (!manager) throw new Error(`Reporting manager ${u.manager_email} was not found. Import the ${requiredManagerRole} first or check Manager Email.`);
          if (String(manager.role).toUpperCase() !== requiredManagerRole) throw new Error(`${u.manager_email} must have role ${requiredManagerRole}.`);
          managerId = manager.id;
        }

        const temporaryPassword = makeTemporaryPassword();
        const { data: createData, error: createError } = await adminClient.auth.admin.createUser({
          email: u.email,
          password: temporaryPassword,
          email_confirm: true,
          user_metadata: { full_name: u.full_name },
        });
        if (createError) throw createError;
        if (!createData.user) throw new Error("Supabase did not return the new user record.");
        createdUserId = createData.user.id;

        const { error: profileError } = await adminClient.from("profiles").upsert({
          id: createdUserId,
          full_name: u.full_name,
          email: u.email,
          role: u.role,
          manager_id: managerId,
          is_active: true,
        }, { onConflict: "id" });
        if (profileError) throw profileError;

        const linkOptions: Record<string, string> = {};
        if (APP_REDIRECT_URL) linkOptions.redirectTo = APP_REDIRECT_URL;
        const { data: linkData, error: linkError } = await adminClient.auth.admin.generateLink({
          type: "recovery",
          email: u.email,
          options: linkOptions,
        });
        if (linkError) throw linkError;

        results.push({
          full_name: u.full_name,
          email: u.email,
          role: u.role,
          success: true,
          temporary_password: temporaryPassword,
          password_setup_link: linkData.properties?.action_link || "",
        });
      } catch (error) {
        if (createdUserId) {
          await adminClient.auth.admin.deleteUser(createdUserId);
        }
        results.push({
          full_name: u.full_name,
          email: u.email,
          role: u.role,
          success: false,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }

    const successCount = results.filter((r) => r.success).length;
    const failedCount = results.length - successCount;
    return json({
      message: `Bulk import finished: ${successCount} user(s) created, ${failedCount} failed.`,
      results: results.sort((a, b) => users.findIndex((u) => u.email === a.email) - users.findIndex((u) => u.email === b.email)),
    });
  } catch (error) {
    return json({ error: error instanceof Error ? error.message : String(error) }, 500);
  }
});
