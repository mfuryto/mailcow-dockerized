<?php
require_once $_SERVER['DOCUMENT_ROOT'] . '/inc/prerequisites.inc.php';

if (!isset($_SESSION['mailcow_cc_role'])) {
  $_SESSION['oauth2_request'] = $_SERVER['REQUEST_URI'];
  header('Location: /?oauth');
  exit;
}

protect_route(['user']);
if (isset($_SESSION['dual-login'])) {
  http_response_code(403);
  exit;
}

$request = OAuth2\Request::createFromGlobals();
$response = new OAuth2\Response();

if (!$oauth2_server->validateAuthorizeRequest($request, $response)) {
  $response->send();
  exit;
}

if (empty($_SESSION['mailcow_cc_username'])) {
  header('Location: /?oauth');
  exit;
}

// A mailbox or its domain may have been disabled since sign-in.
$stmt = $pdo->prepare("SELECT 1 FROM `mailbox` m
  JOIN `domain` d ON d.domain = m.domain
  WHERE m.username = :username AND m.active = 1 AND d.active = 1");
$stmt->execute([':username' => $_SESSION['mailcow_cc_username']]);
if (!$stmt->fetchColumn()) {
  http_response_code(403);
  exit;
}

$client_id = $oauth2_server->getAuthorizeController()->getClientId();
$trusted_client = oauth2trusted($client_id);

if (!$trusted_client && !isset($_POST['authorized'])) {
  require_once $_SERVER['DOCUMENT_ROOT'] . '/inc/header.inc.php';

  $template = 'oauth/authorize.twig';
  $template_data = [];

  require_once $_SERVER['DOCUMENT_ROOT'] . '/inc/footer.inc.php';
  exit;
}

// print the authorization code if the user has authorized your client
$is_authorized = ($trusted_client || ($_POST['authorized'] ?? '') === '1');
$oauth2_server->handleAuthorizeRequest($request, $response, $is_authorized, $_SESSION['mailcow_cc_username']);
if ($is_authorized) {
  unset($_SESSION['oauth2_request']);
  if ($GLOBALS['OAUTH2_FORGET_SESSION_AFTER_LOGIN'] === true) {
    session_unset();
    session_destroy();
  }
  header('Location: ' . $response->getHttpHeader('Location'));
  exit;
}
