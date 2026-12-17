/* The script of RaadMap's HTML report. The page reads in full without it:
   it only adds a box that narrows the hosts shown, and unfolds every folded
   part before the page is printed. It reads nothing but the page and sends
   nothing anywhere. */
(function () {
  "use strict";

  var filter = document.getElementById("filter");
  var box = document.getElementById("filter-box");
  var count = document.getElementById("filter-count");
  var rows = document.querySelectorAll("tr[data-host]");

  function narrow() {
    var wanted = box.value.trim().toLowerCase();
    var shown = 0;
    for (var i = 0; i < rows.length; i++) {
      var section = document.getElementById(rows[i].getAttribute("data-host"));
      var text = (rows[i].textContent + " " + (section ? section.textContent : "")).toLowerCase();
      var keep = wanted === "" || text.indexOf(wanted) !== -1;
      rows[i].hidden = !keep;
      if (section) {
        section.hidden = !keep;
      }
      if (keep) {
        shown++;
      }
    }
    count.textContent = wanted === "" ? "" : shown + " of " + rows.length + " shown";
  }

  if (filter && box && count && rows.length > 1) {
    filter.hidden = false;
    box.addEventListener("input", narrow);
  }

  window.addEventListener("beforeprint", function () {
    var folded = document.querySelectorAll("details:not([open])");
    for (var i = 0; i < folded.length; i++) {
      folded[i].open = true;
    }
  });
})();
