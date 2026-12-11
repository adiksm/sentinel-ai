/* Sentinel scanner form. Used by home.html and index.html.
   Needs analyze.js loaded first. Quick test buttons (data-test) are optional. */
(function () {
  var form = document.getElementById('scanForm');
  if (!form) return;
  var input = document.getElementById('urlInput');
  var btn = document.getElementById('scanBtn');
  var error = document.getElementById('scanError');
  var result = document.getElementById('result');
  var idle = btn.textContent;

  /* Test links from the original scanner page, cycled in order on each click. */
  var TESTS = {
    aman: [
      'https://www.kemendikdasmen.go.id/',
      'https://bca.co.id',
      'https://ruangguru.com',
      'https://www.kominfo.go.id',
      'https://play.google.com/store/games?hl=id',
      'https://www.ui.ac.id'
    ],
    bahaya: [
      'https://www.rajadana-gacor.xyz/register?code=Z55S47Y5',
      'https://garuda138gas.com/account/register/235936518',
      'https://mahjongwaysgacor.vip',
      'https://slot88situs.com/',
      'https://maxwinslot777.xyz',
      'https://situsgacormalamini.biz'
    ]
  };
  var testIndex = { aman: 0, bahaya: 0 };

  document.querySelectorAll('[data-test]').forEach(function (b) {
    b.addEventListener('click', function () {
      var kind = b.getAttribute('data-test');
      var list = TESTS[kind] || [];
      if (!list.length) return;
      input.value = list[testIndex[kind]];
      testIndex[kind] = (testIndex[kind] + 1) % list.length;
      form.dispatchEvent(new Event('submit', { cancelable: true }));
    });
  });

  function fail(msg) {
    error.textContent = msg;
    error.hidden = false;
    input.focus();
  }

  form.addEventListener('submit', async function (e) {
    e.preventDefault();
    error.hidden = true;
    var value = input.value.trim();
    if (!value) return fail('Masukkan tautan terlebih dahulu.');
    if (value.indexOf('.') === -1) return fail('Masukkan alamat yang valid, misalnya contoh.com.');

    var url = /^[a-z]+:\/\//i.test(value) ? value : 'http://' + value;
    btn.disabled = true;
    btn.textContent = 'Memeriksa…';
    try {
      var data = await sentinelAnalyze(url);
      renderSentinelResult(result, data, url);
    } catch (err) {
      renderSentinelError(result, sentinelErrorMessage(err));
    } finally {
      btn.disabled = false;
      btn.textContent = idle;
    }
  });
})();
