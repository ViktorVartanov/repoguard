const params = new URLSearchParams(location.search);
const q = params.get('q');
document.getElementById('title').innerHTML = 'Results for ' + q;
document.getElementById('subtitle').textContent = 'Results for ' + q;
