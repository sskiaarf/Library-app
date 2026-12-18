document.addEventListener('DOMContentLoaded', function () {
  var sb = document.getElementById('sidebar'), mb = document.getElementById('menu-btn');
  if (mb && sb) mb.addEventListener('click', function () { sb.classList.toggle('open'); });

  document.querySelectorAll('[data-toggle-pw]').forEach(function (b) {
    b.addEventListener('click', function () {
      var i = document.getElementById(b.dataset.togglePw), show = i.type === 'password';
      i.type = show ? 'text' : 'password';
      b.textContent = show ? 'Sembunyikan' : 'Tampilkan';
    });
  });

  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) { if (!confirm(f.dataset.confirm)) e.preventDefault(); });
  });

  var lock = document.getElementById('lock');
  if (lock) {
    var s = parseInt(lock.dataset.seconds, 10), cd = document.getElementById('cd'), btn = document.getElementById('login-btn');
    if (btn) btn.disabled = true;
    var t = setInterval(tick, 1000); tick();
    function tick() {
      if (s <= 0) {
        cd.textContent = '00:00'; lock.className = 'alert ok';
        lock.querySelector('.msg').textContent = 'Waktu penguncian selesai. Silakan login kembali.';
        if (btn) btn.disabled = false; clearInterval(t); return;
      }
      cd.textContent = String(Math.floor(s / 60)).padStart(2, '0') + ':' + String(s % 60).padStart(2, '0');
      s--;
    }
  }
});
