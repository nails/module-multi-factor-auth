<div id="mfa-submitting" style="display: none" class="form__group text-center">
    Please wait...
</div>
<?=scriptOpen()?>
(function() {
    var container = document.getElementById('mfa-controls');
    var submitting = document.getElementById('mfa-submitting');
    var isSubmitting = false;

    if (!container) {
        return;
    }

    container.addEventListener('submit', function(e) {
        if (isSubmitting) {
            e.preventDefault();
            return;
        }

        isSubmitting = true;

        if (submitting) {
            submitting.style.display = 'block';
        }

        setTimeout(function() {
            var controls = container.querySelectorAll('button, input, select, textarea');
            for (var i = 0; i < controls.length; i++) {
                controls[i].disabled = true;
            }
        }, 0);
    });

    window.addEventListener('pageshow', function(e) {
        if (!e.persisted) {
            return;
        }

        isSubmitting = false;

        if (submitting) {
            submitting.style.display = 'none';
        }

        var controls = container.querySelectorAll('button, input, select, textarea');
        for (var i = 0; i < controls.length; i++) {
            controls[i].disabled = false;
        }
    });
})();
<?=scriptClose()?>
