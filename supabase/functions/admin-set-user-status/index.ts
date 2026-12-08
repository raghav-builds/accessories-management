
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers":
    "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  const respond = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });

  try {
    if (req.method !== "POST") {
      return respond({ error: "Method not allowed." }, 405);
    }

    const authHeader = req.headers.get("Authorization");
    if (!authHeader?.startsWith("Bearer ")) {
      return respond({ error: "Login required." }, 401);
    }

    const token = authHeader.replace("Bearer ", "").trim();

    const supabaseUrl = Deno.env.get("SUPABASE_URL")!;
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;

    if (!supabaseUrl || !serviceKey) {
      throw new Error("Supabase server secrets are missing.");
    }

    const admin = createClient(supabaseUrl, serviceKey, {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
      },
    });

    // Verify the person making this request.
    const { data: authData, error: authError } =
      await admin.auth.getUser(token);

    if (authError || !authData.user) {
      return respond({ error: "Invalid login session." }, 401);
    }

    const adminId = authData.user.id;

    const { data: adminProfile, error: adminProfileError } =
      await admin
        .from("profiles")
        .select("role")
        .eq("id", adminId)
        .single();

    if (
      adminProfileError ||
      String(adminProfile?.role || "").toLowerCase() !== "admin"
    ) {
      return respond({ error: "Only Admin can change user status." }, 403);
    }

    const body = await req.json();
    const userId = String(body.user_id || "").trim();
    const isActive = body.is_active;

    if (!userId || typeof isActive !== "boolean") {
      return respond({ error: "Valid user_id and is_active are required." }, 400);
    }

    if (userId === adminId) {
      return respond({ error: "You cannot disable your own account." }, 400);
    }

    const { data: target, error: targetError } = await admin
      .from("profiles")
      .select("id, role")
      .eq("id", userId)
      .maybeSingle();

    if (targetError || !target) {
      return respond({ error: "User profile not found." }, 404);
    }

    // Ban or unban the Supabase Auth account.
    const { error: authUpdateError } =
      await admin.auth.admin.updateUserById(userId, {
        ban_duration: isActive ? "none" : "876000h",
      });

    if (authUpdateError) {
      throw authUpdateError;
    }

    // Update the application's user status.
    const { error: profileUpdateError } = await admin
      .from("profiles")
      .update({ is_active: isActive })
      .eq("id", userId);

    if (profileUpdateError) {
      // Roll back the Auth ban if the database update fails.
      await admin.auth.admin.updateUserById(userId, {
        ban_duration: isActive ? "876000h" : "none",
      });
      throw profileUpdateError;
    }

    return respond({
      success: true,
      user_id: userId,
      is_active: isActive,
      message: isActive
        ? "User enabled successfully."
        : "User disabled successfully.",
    });
  } catch (error) {
    return respond(
      { error: error instanceof Error ? error.message : "Unexpected error." },
      500,
    );
  }
});
