import { Link, useLocation } from "react-router-dom";

export default function Layout({ children }) {
  const { pathname } = useLocation();

  return (
    <div className="app-shell">
      <header className="site-header">
        <div className="header-inner">
          <Link to="/" className="brand">
            <svg
              className="brand-icon"
              width="22"
              height="22"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M12 2l7 4v6c0 5-3.5 9.5-7 10-3.5-.5-7-5-7-10V6l7-4z" />
              <path d="M9 12l2 2 4-4" />
            </svg>
            <span>Repo Doctor</span>
          </Link>
          <nav className="nav-links" aria-label="Main navigation">
            <Link to="/" className={pathname === "/" ? "nav-link active" : "nav-link"}>
              Home
            </Link>
            <Link
              to="/history"
              className={pathname === "/history" ? "nav-link active" : "nav-link"}
            >
              History
            </Link>
          </nav>
        </div>
      </header>

      <main className="main-content">{children}</main>

      <footer className="site-footer">
        <div className="footer-inner">
          <p>
            Repo Doctor scans the default branch of public GitHub repos. Not a substitute
            for a security review.
          </p>
          <a
            href="https://github.com/dakshdagwar1234/Repo_doc"
            target="_blank"
            rel="noopener noreferrer"
          >
            GitHub Repo
          </a>
        </div>
      </footer>
    </div>
  );
}
