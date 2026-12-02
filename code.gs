const TARGET_WORKER_URL = 'https://your-worker.workers.dev/tunnel';

function doGet(e) {
  return HtmlService.createHtmlOutput('<h1>Welcome</h1>');
}

function doPost(e) {
  try {
    if (!e || !e.postData || !e.postData.contents) {
      return writeJson_({ status: 400, error: 'Empty body' });
    }

    const reqPayload = JSON.parse(e.postData.contents);
    const sid = String(reqPayload.sid || '');
    const action = String(reqPayload.action || 'push');
    const rawBytes = reqPayload.data ? Utilities.base64Decode(reqPayload.data) : [];

    const reqOpts = {
      method: 'post',
      contentType: 'application/octet-stream',
      headers: {
        'X-Session-ID': sid,
        'X-Action': action,
      },
      muteHttpExceptions: true,
    };

    if (rawBytes.length > 0) {
      reqOpts.payload = Utilities.newBlob(rawBytes).getBytes();
    }

    const upstream = UrlFetchApp.fetch(TARGET_WORKER_URL, reqOpts);
    const status = upstream.getResponseCode();
    const outBytes = upstream.getContent();
    const respHeaders = upstream.getHeaders();
    const alive = respHeaders['X-Session-Alive'] || respHeaders['x-session-alive'] || '1';

    return writeJson_({
      status: status,
      alive: String(alive),
      data: outBytes.length > 0 ? Utilities.base64Encode(outBytes) : '',
    });
  } catch (err) {
    return writeJson_({
      status: 500,
      error: String(err && err.message ? err.message : err),
    });
  }
}

function writeJson_(payload) {
  return ContentService.createTextOutput(JSON.stringify(payload))
    .setMimeType(ContentService.MimeType.JSON);
}
