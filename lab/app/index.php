<?php
// Deliberately weak demo app for secaudit's local DAST lab. Binds to localhost only. Contains NO real secrets.
session_start();
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);

function page(string $body): void { echo "<!doctype html><html><body>$body</body></html>"; }

switch ($path) {
    case '/':
        // reflected output without escaping (intentional finding for the scanners)
        $q = $_GET['q'] ?? '';
        page("<h1>Lab Shop</h1><a href='/login'>Login</a> <a href='/account'>Account</a> "
           . "<form><input name='q'><button>Search</button></form><p>Results for: $q</p>");
        break;
    case '/login':
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            if (!hash_equals($_SESSION['csrf'] ?? '', $_POST['_csrf_token'] ?? '')) { http_response_code(403); page('bad csrf'); break; }
            if (($_POST['_username'] ?? '') === 'demo' && ($_POST['_password'] ?? '') === 'demo-pass') {
                $_SESSION['user'] = 'demo';
                header('Location: /account');
                break;
            }
            http_response_code(401); page('invalid credentials'); break;
        }
        $_SESSION['csrf'] = bin2hex(random_bytes(16));
        page("<form method='post'><input type='hidden' name='_csrf_token' value='{$_SESSION['csrf']}'>"
           . "<input name='_username'><input name='_password' type='password'><button>Login</button></form>");
        break;
    case '/api/login':
        $b = json_decode(file_get_contents('php://input'), true) ?? [];
        if (($b['username'] ?? '') === 'demo' && ($b['password'] ?? '') === 'demo-pass') {
            header('Content-Type: application/json');
            echo json_encode(['token' => 'lab-token-123']);
        } else { http_response_code(401); echo '{}'; }
        break;
    case '/api/me':
        if (($_SERVER['HTTP_AUTHORIZATION'] ?? '') === 'Bearer lab-token-123') { header('Content-Type: application/json'); echo '{"user":"demo"}'; }
        else { http_response_code(401); echo '{}'; }
        break;
    case '/account':
        if (empty($_SESSION['user'])) { header('Location: /login'); break; }
        page("<p>Hello demo</p><a href=\"/logout\">logout</a>");
        break;
    case '/logout':
        session_destroy(); header('Location: /'); break;
    case '/.env':
        header('Content-Type: text/plain');
        echo "APP_ENV=dev\nAPP_SECRET=lab-not-a-secret\nDATABASE_URL=mysql://root:changeme@db:3306/lab\n";
        break;
    default:
        http_response_code(404); page('not found');
}
