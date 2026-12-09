import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

const allowedRoles: Record<string, string> = {
  "rm": "rm",
  "srm": "srm",
  "sm": "sm",
  "accessories manager": "accessories_manager",
  "accessories_manager": "accessories_manager",
  "accessories general manager": "accessories_general_manager",
  "accessories_general_manager": "accessories_general_manager",
  "ca": "ca",
  "md": "md",
  "admin": "admin",
};

function response(data: unknown, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  if (req.method !== "POST") {
    return response({ error: "Method not allowed" }, 405);
  }

  try {
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const anonKey =
      Deno.env.get("SUPABASE_ANON_KEY") ||
      Deno.env.get("SUPABASE_PUBLISHABLE_KEY");
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

    if (!supabaseUrl || !anonKey || !serviceRoleKey) {
      return response({ error: "Server configuration missing" }, 500);
    }

    const authHeader = req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) {
      return response({ error: "Authorization token missing" }, 401);
    }

    const token = authHeader.replace("Bearer ", "").trim();

    const authClient = createClient(supabaseUrl, anonKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });

    const { data: authData, error: authError } =
      await authClient.auth.getUser(token);

    if (authError || !authData.user) {
      return response({ error: "Invalid login session" }, 401);
    }

    const adminClient = createClient(supabaseUrl, serviceRoleKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });

    const { data: adminProfile, error: profileError } = await adminClient
      .from("profiles")
      .select("id, role, is_active")
      .eq("id", authData.user.id)
      .maybeSingle();

    if (profileError) {
      return response(
        { error: "Admin profile lookup failed: " + profileError.message },
        403,
      );
    }

    const callerRole = String(adminProfile?.role ?? "").trim().toLowerCase();
    if (callerRole !== "admin" || adminProfile?.is_active === false) {
      return response(
        {
          error: "Admin role required to create users",
          actualRole: adminProfile?.role ?? null,
        },
        403,
      );
    }

    const body = await req.json();

    const full_name = String(body.full_name ?? "").trim();
    const email = String(body.email ?? "").trim().toLowerCase();
    const password = String(body.password ?? "");
    const requestedRole = String(body.role ?? "").trim().toLowerCase();
    const role = allowedRoles[requestedRole];
    const manager_id = body.manager_id ? String(body.manager_id).trim() : null;

    if (!full_name || !email || !password || !role) {
      return response(
        { error: "Full name, email, password and valid role are required" },
        400,
      );
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return response({ error: "Invalid email address" }, 400);
    }

    if (password.length < 8) {
      return response(
        { error: "Password must contain at least 8 characters" },
        400,
      );
    }

    const requiredManagerRole: Record<string, string> = {
      rm: "srm",
      srm: "sm",
    };

    const expectedManagerRole = requiredManagerRole[role];

    if (expectedManagerRole && !manager_id) {
      return response(
        { error: `${role.toUpperCase()} must have a reporting manager` },
        400,
      );
    }

    if (manager_id) {
      const { data: manager, error: managerError } = await adminClient
        .from("profiles")
        .select("id, role")
        .eq("id", manager_id)
        .maybeSingle();

      if (managerError || !manager) {
        return response({ error: "Selected manager was not found" }, 400);
      }

      const managerRoleNorm = String(manager.role ?? "").trim().toLowerCase();
      if (!expectedManagerRole || managerRoleNorm !== expectedManagerRole) {
        return response(
          {
            error: `Selected manager must have role ${expectedManagerRole ?? "none"}`,
          },
          400,
        );
      }
    }

    const { data: created, error: createError } =
      await adminClient.auth.admin.createUser({
        email,
        password,
        email_confirm: true,
        user_metadata: { full_name },
      });

    if (createError || !created.user) {
      return response(
        { error: createError?.message ?? "Unable to create Auth user" },
        400,
      );
    }

      const { error: insertError } = await adminClient
      .from("profiles")
      .upsert(
        {
          id: created.user.id,
          full_name,
          email,
          role,
          manager_id,
          is_active: true,
        },
        { onConflict: "id" },
      );;

    if (insertError) {
      await adminClient.auth.admin.deleteUser(created.user.id);
      return response(
        { error: "Profile creation failed: " + insertError.message },
        400,
      );
    }

    return response(
      {
        success: true,
        message: "User created successfully",
        user: {
          id: created.user.id,
          email,
          full_name,
          role,
          manager_id,
        },
      },
      201,
    );
  } catch (error) {
    return response(
      {
        error: error instanceof Error ? error.message : "Unexpected server error",
      },
      500,
    );
  }
});
