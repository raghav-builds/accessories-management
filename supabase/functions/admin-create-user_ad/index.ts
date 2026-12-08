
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
    const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

    if (!supabaseUrl || !anonKey || !serviceRoleKey) {
      return response({ error: "Server configuration missing" }, 500);
    }

    const authHeader = req.headers.get("Authorization");

    if (!authHeader?.startsWith("Bearer ")) {
      return response({ error: "Authorization token missing" }, 401);
    }

    const token = authHeader.replace("Bearer ", "");

    // Verify the logged-in user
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

    // Only Admin can create users
    const { data: adminProfile, error: profileError } = await adminClient
      .from("profiles")
      .select("id, role")
      .eq("id", authData.user.id)
      .single();

    console.log("ADMIN CHECK:", {
  loggedInUserId: authData.user.id,
  profileId: adminProfile?.id ?? null,
  profileRole: adminProfile?.role ?? null,
  profileError: profileError?.message ?? null,
});

if (profileError) {
  console.error("ADMIN PROFILE LOOKUP ERROR:", profileError);

  return response({
    error: "Admin profile lookup failed: " + profileError.message,
    userId: authData.user.id,
  }, 403);
}

if (
  String(adminProfile?.role ?? "").trim().toLowerCase() !== "admin"
) {
  return response({
    error: "Admin role mismatch",
    userId: authData.user.id,
    actualRole: adminProfile?.role ?? null,
  }, 403);
}

    const body = await req.json();

    const full_name = String(body.full_name ?? "").trim();
    const email = String(body.email ?? "").trim().toLowerCase();
    const password = String(body.password ?? "");
    const requestedRole = String(body.role ?? "").trim().toLowerCase();
    const role = allowedRoles[requestedRole];
    const manager_id = body.manager_id
      ? String(body.manager_id).trim()
      : null;

    if (!full_name || !email || !password || !role) {
      return response({
        error: "Full name, email, password and valid role are required",
      }, 400);
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return response({ error: "Invalid email address" }, 400);
    }

    if (password.length < 8) {
      return response({
        error: "Password must contain at least 8 characters",
      }, 400);
    }

    // RM must report to SRM; SRM must report to SM
    const requiredManagerRole: Record<string, string> = {
      rm: "srm",
      srm: "sm",
    };

    const expectedManagerRole = requiredManagerRole[role];

    if (expectedManagerRole && !manager_id) {
      return response({
        error: `${role.toUpperCase()} must have a reporting manager`,
      }, 400);
    }

    if (manager_id) {
      const { data: manager, error: managerError } = await adminClient
        .from("profiles")
        .select("id, role")
        .eq("id", manager_id)
        .single();

      if (managerError || !manager) {
        return response({ error: "Selected manager was not found" }, 400);
      }

      if (!expectedManagerRole || manager.role !== expectedManagerRole) {
        return response({
          error: `Selected manager must have role ${expectedManagerRole ?? "none"}`,
        }, 400);
      }
    }

    // Create Supabase Auth account
    const { data: created, error: createError } =
      await adminClient.auth.admin.createUser({
        email,
        password,
        email_confirm: true,
        user_metadata: { full_name },
      });

    if (createError || !created.user) {
      return response({
        error: createError?.message ?? "Unable to create Auth user",
      }, 400);
    }

    // Create the user's profile
    const { error: insertError } = await adminClient
      .from("profiles")
      .insert({
        id: created.user.id,
        full_name,
        email,
        role,
        manager_id,
      });

    if (insertError) {
      // Roll back Auth user if profile creation fails
      await adminClient.auth.admin.deleteUser(created.user.id);

      return response({
        error: "Profile creation failed: " + insertError.message,
      }, 400);
    }

    return response({
      success: true,
      message: "User created successfully",
      user: {
        id: created.user.id,
        email,
        full_name,
        role,
        manager_id,
      },
    }, 201);
  } catch (error) {
    return response({
      error: error instanceof Error ? error.message : "Unexpected server error",
    }, 500);
  }
});

