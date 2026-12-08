Behaviour.specify("select.ptai-source-syntax", "ptai-source-syntax", 0, function (select) {
    var scope = select.closest(".ptai-source-scope");
    if (!scope) {
        return;
    }

    function update() {
        scope.setAttribute("data-source-syntax", select.value);
    }

    select.addEventListener("change", update);
    update();
});
