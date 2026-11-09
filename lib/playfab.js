/**
 * Server-side PlayFab login, issued only after Meta attestation passes.
 *
 * WHY
 * The game used to log in with Client/LoginWithCustomID using the headset's
 * device ID. That ID is not a secret (it was even written to the Discord log
 * channels), so anyone who learned it could log in as that player, and a
 * modded APK could log in without ever passing attestation.
 *
 * Now the PlayFab session is created HERE, with Server/LoginWithServerCustomId,
 * which only a holder of the PlayFab secret key can call. The server custom ID
 * is derived from the device ID that META attested (device_state.unique_id),
 * so no client can choose it. No attestation -> no session -> no Photon token.
 *
 * MIGRATION
 * Existing accounts are keyed by the old client custom ID. On a device's first
 * attested login the game also sends a session ticket from its old-style login;
 * that account is linked to the new server custom ID once, and the game then
 * unlinks the old custom ID so the device ID stops working as a login.
 */

const crypto = require('crypto');

function config() {
  return {
    titleId: (process.env.PLAYFAB_TITLE_ID || '').trim(),
    secretKey: (process.env.PLAYFAB_SECRET_KEY || '').trim(),
  };
}

function configured() {
  const c = config();
  return !!(c.titleId && c.secretKey);
}

/** Calls a PlayFab Server API. Resolves {ok, data, error, errorCode, errorMessage, errorDetails}. */
async function serverCall(path, body) {
  const c = config();
  if (!c.titleId || !c.secretKey) {
    return { ok: false, error: 'NotConfigured', errorMessage: 'PlayFab is not configured' };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch(`https://${encodeURIComponent(c.titleId)}.playfabapi.com/Server/${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-SecretKey': c.secretKey },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    let json = null;
    try { json = await res.json(); } catch (e) { json = null; }
    if (!res.ok || !json || json.code !== 200) {
      return {
        ok: false,
        status: res.status,
        error: (json && json.error) || 'HTTP_' + res.status,
        errorCode: json && json.errorCode,
        errorMessage: (json && json.errorMessage) || null,
        errorDetails: (json && json.errorDetails) || null,
      };
    }
    return { ok: true, data: json.data || {} };
  } catch (err) {
    return { ok: false, error: err && err.name === 'AbortError' ? 'Timeout' : 'Unreachable' };
  } finally {
    clearTimeout(timer);
  }
}

/** The server custom ID for an attested device. Hashed so the raw ID is never stored. */
function serverCustomIdFor(uniqueId) {
  const c = config();
  return 'meta_' + crypto.createHash('sha256').update(c.titleId + ':' + uniqueId).digest('hex').slice(0, 48);
}

function sessionFrom(data, extra) {
  const et = data.EntityToken || {};
  return Object.assign({
    ok: true,
    sessionTicket: data.SessionTicket,
    playFabId: data.PlayFabId,
    newlyCreated: !!data.NewlyCreated,
    entityToken: et.EntityToken || null,
    entityId: (et.Entity && et.Entity.Id) || null,
    entityType: (et.Entity && et.Entity.Type) || null,
    unlinkLegacy: false,
  }, extra || {});
}

function loginRequest(serverCustomId, create) {
  return {
    ServerCustomId: serverCustomId,
    CreateAccount: !!create,
    InfoRequestParameters: { GetUserAccountInfo: false },
  };
}

function banned(r) {
  return {
    ok: false,
    error: 'AccountBanned',
    errorMessage: r.errorMessage || 'The account making this request is currently banned',
    errorDetails: r.errorDetails || null,
  };
}

/** The server custom ID for a Meta user whose ID Meta confirmed. Stable for the life of the account. */
function serverCustomIdForUser(metaUserId) {
  const c = config();
  return 'metauser_' + crypto.createHash('sha256').update(c.titleId + ':user:' + metaUserId).digest('hex').slice(0, 48);
}

function isBanned(r) { return r.error === 'AccountBanned' || r.errorCode === 1002; }
function isNotFound(r) { return r.error === 'AccountNotFound' || r.errorCode === 1001; }

/**
 * Accounts made before Meta user IDs were used are keyed on the attestation
 * device ID. Move such an account onto the user key, so it survives Meta
 * refreshing the device ID every 30 days.
 * Returns a session, a ban, or null when there is nothing to move.
 */
async function moveDeviceAccountToUser(deviceSid, userSid) {
  const r = await serverCall('LoginWithServerCustomId', loginRequest(deviceSid, false));
  if (isBanned(r)) return banned(r);
  if (!r.ok) return null;

  const playFabId = r.data.PlayFabId;
  const unlink = await serverCall('UnlinkServerCustomId', { PlayFabId: playFabId, ServerCustomId: deviceSid });
  if (!unlink.ok) return sessionFrom(r.data); // still usable, retried next launch

  const link = await serverCall('LinkServerCustomId', { PlayFabId: playFabId, ServerCustomId: userSid, ForceLink: false });
  if (!link.ok) {
    // Put the device key back so the player is not stranded.
    await serverCall('LinkServerCustomId', { PlayFabId: playFabId, ServerCustomId: deviceSid, ForceLink: false });
    return sessionFrom(r.data);
  }

  const again = await serverCall('LoginWithServerCustomId', loginRequest(userSid, false));
  if (again.ok) return sessionFrom(again.data, { migrated: true });
  if (isBanned(again)) return banned(again);
  return sessionFrom(r.data);
}

/**
 * Log the attested device in, linking or creating its account as needed.
 * @param {string} uniqueId  device_state.unique_id from Meta's verified claims
 * @param {string} legacyTicket optional session ticket from the old login (migration)
 * @param {string} metaUserId optional Meta user ID, ONLY when Meta confirmed it via user proof
 */
async function loginAttestedDevice(uniqueId, legacyTicket, metaUserId) {
  if (!configured()) return { ok: false, error: 'NotConfigured' };
  if (typeof uniqueId !== 'string' || uniqueId.length < 4) return { ok: false, error: 'NoDeviceId' };

  const deviceSid = serverCustomIdFor(uniqueId);
  const userSid = metaUserId ? serverCustomIdForUser(metaUserId) : null;
  const sid = userSid || deviceSid;

  let r = await serverCall('LoginWithServerCustomId', loginRequest(sid, false));
  if (r.ok) return sessionFrom(r.data);
  if (isBanned(r)) return banned(r);
  if (!isNotFound(r)) return { ok: false, error: r.error || 'LoginFailed' };

  if (userSid) {
    const moved = await moveDeviceAccountToUser(deviceSid, userSid);
    if (moved) return moved;
  }

  // First attested login from this device. Bring the old account across if the
  // game proved it owns one.
  if (typeof legacyTicket === 'string' && legacyTicket.length > 0 && legacyTicket.length < 4096) {
    const auth = await serverCall('AuthenticateSessionTicket', { SessionTicket: legacyTicket });
    const legacyId = auth.ok && !auth.data.IsSessionTicketExpired && auth.data.UserInfo && auth.data.UserInfo.PlayFabId;
    if (legacyId) {
      // Never take over an account another device has already claimed.
      const info = await serverCall('GetUserAccountInfo', { PlayFabId: legacyId });
      const claimed = info.ok && info.data.UserInfo && info.data.UserInfo.ServerCustomIdInfo &&
        info.data.UserInfo.ServerCustomIdInfo.CustomId;
      if (info.ok && !claimed) {
        const link = await serverCall('LinkServerCustomId', { PlayFabId: legacyId, ServerCustomId: sid, ForceLink: false });
        if (link.ok) {
          r = await serverCall('LoginWithServerCustomId', loginRequest(sid, false));
          if (r.ok) return sessionFrom(r.data, { unlinkLegacy: true, migrated: true });
          if (r.error === 'AccountBanned' || r.errorCode === 1002) return banned(r);
          return { ok: false, error: r.error || 'LoginFailed' };
        }
      }
    }
  }

  r = await serverCall('LoginWithServerCustomId', loginRequest(sid, true));
  if (r.ok) return sessionFrom(r.data);
  if (r.error === 'AccountBanned' || r.errorCode === 1002) return banned(r);
  return { ok: false, error: r.error || 'LoginFailed' };
}

module.exports = { configured, loginAttestedDevice, serverCustomIdFor, serverCustomIdForUser, serverCall };
