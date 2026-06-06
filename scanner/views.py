from django.shortcuts import render
from django.http import JsonResponse
from .logic import OWASPTester


def index(request):
    """Render the main scanner dashboard."""
    return render(request, 'scanner/index.html')


def run_scan(request):
    """API endpoint that triggers the vulnerability scan."""
    if request.method == "POST":
        target = request.POST.get('url', '').strip()
        if not target:
            return JsonResponse({"error": "No URL provided"}, status=400)

        # Ensure the URL has a scheme.
        if not target.startswith(("http://", "https://")):
            target = "http://" + target

        tester = OWASPTester(target)
        results = tester.run_tests()

        return JsonResponse({
            "results": results,
            "target": target,
            "count": len(results),
        })

    return JsonResponse({"error": "Invalid request method"}, status=400)
