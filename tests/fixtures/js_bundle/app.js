// Bundle JS sintético para tests M18
const API_BASE = '/api/v1';

function fetchUsers() {
  return fetch('/api/v1/users');
}

function fetchUser(id) {
  return fetch(`/api/v1/users/${id}`);
}

function createUser(data) {
  return axios.post('/api/v1/users', data);
}

function getAdminPanel() {
  return fetch('/admin/dashboard');
}

function getConfig() {
  return fetch('/api/v1/config');
}

// Fuente externa - no debe detectarse
fetch('https://external.com/api/data');

// Archivo estatico - no debe detectarse
fetch('/assets/logo.png');

// Source map referencia
//# sourceMappingURL=app.js.map
