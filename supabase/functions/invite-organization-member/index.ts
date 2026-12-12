import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const allowedOrigin = Deno.env.get("APP_ALLOWED_ORIGIN");
const corsHeaders = {
  ...(allowedOrigin ? { "Access-Control-Allow-Origin": allowedOrigin } : {}),
  "Vary": "Origin",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function json(status: number, body: Record<string, unknown>) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

Deno.serve(async (req) => {
  if (!allowedOrigin) return json(500, { error: "APP_ALLOWED_ORIGIN is not configured." });
  const requestOrigin = req.headers.get("Origin");
  if (requestOrigin && requestOrigin !== allowedOrigin) return json(403, { error: "Origin not allowed." });
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return json(405, { error: "Method not allowed." });

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!supabaseUrl || !anonKey || !serviceRoleKey) {
    return json(500, { error: "The server is missing required Supabase configuration." });
  }

  const authHeader = req.headers.get("Authorization");
  if (!authHeader?.startsWith("Bearer ")) return json(401, { error: "Authentication required." });

  let payload: { email?: string; role_id?: string; redirect_to?: string };
  try {
    payload = await req.json();
  } catch {
    return json(400, { error: "Request body must be valid JSON." });
  }

  const email = String(payload.email ?? "").trim().toLowerCase();
  const roleId = String(payload.role_id ?? "").trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json(400, { error: "Enter a valid email address." });
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(roleId)) return json(400, { error: "Choose a valid role." });

  const userClient = createClient(supabaseUrl, anonKey, {
    global: { headers: { Authorization: authHeader } },
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const adminClient = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const { data: authData, error: authError } = await userClient.auth.getUser();
  if (authError || !authData.user) return json(401, { error: "Your session is invalid or expired." });
  const actorId = authData.user.id;

  const { data: orgId, error: orgError } = await userClient.rpc("current_organization_id");
  if (orgError || !orgId) return json(403, { error: "Your account is not an active organisation member." });

  const { data: allowed, error: permissionError } = await userClient.rpc("has_org_permission", {
    p_organization_id: orgId,
    p_group_key: "system_administration",
    p_min_level: "admin",
  });
  if (permissionError || allowed !== true) return json(403, { error: "You do not have permission to invite team members." });

  const { data: role, error: roleError } = await adminClient
    .from("roles")
    .select("id, role_key, role_name")
    .eq("id", roleId)
    .maybeSingle();
  if (roleError || !role) return json(400, { error: "The selected role does not exist." });
  if (role.role_key === "administrator") return json(403, { error: "Administrator invitations are disabled in this workflow. Assign administrator access through a separately verified owner process." });

  const { data: existingMembership, error: membershipLookupError } = await adminClient
    .from("organization_members")
    .select("id, member_status")
    .eq("organization_id", orgId)
    .ilike("invited_email", email)
    .maybeSingle();
  if (membershipLookupError) return json(500, { error: "Could not check existing team membership." });
  if (existingMembership) return json(409, { error: "This email already has a membership or invitation in this organisation." });

  const redirectTo = payload.redirect_to;
  if (redirectTo) {
    try {
      if (new URL(redirectTo).origin !== new URL(allowedOrigin).origin) {
        return json(400, { error: "The invitation redirect URL is not allowed." });
      }
    } catch {
      return json(400, { error: "The invitation redirect URL is invalid." });
    }
  }

  const { data: invited, error: inviteError } = await adminClient.auth.admin.inviteUserByEmail(email, {
    redirectTo: redirectTo || undefined,
    data: { invited_to_organization: orgId, invited_role: role.role_key },
  });
  if (inviteError || !invited.user) {
    return json(400, { error: inviteError?.message ?? "Supabase did not return an invited user." });
  }

  const { error: insertError } = await adminClient.from("organization_members").insert({
    organization_id: orgId,
    user_id: invited.user.id,
    role_id: role.id,
    member_status: "pending",
    invited_email: email,
    joined_at: null,
  });

  if (insertError) {
    await adminClient.auth.admin.deleteUser(invited.user.id);
    return json(500, { error: "The invitation could not be linked to the organisation. The newly created invited account was rolled back." });
  }

  return json(200, {
    success: true,
    message: `Invitation sent to ${email}. The member will remain pending until the invitation is accepted and membership is activated.`,
    invited_email: email,
    role_name: role.role_name,
    member_status: "pending",
  });
});
