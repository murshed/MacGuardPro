import Foundation

/// Public about-the-developer details shown in the app's About tab.
/// Source: the developer's about page (name, tagline, stats, skills, links).
public struct DeveloperInfo {
    public static let name = "Fahim Murshid"
    public static let tagline = "Turning Ideas into Intelligent Web Experiences"
    public static let focus = "WordPress · AI · Full-Stack Development"
    public static let experience = "10+ Years Experience (since 2014)"
    public static let availability = "Available for new projects"
    public static let bio = "I help founders, agencies, and creative studios launch fast, secure, high-performing WooCommerce stores, bespoke WordPress themes, and custom plugins that actually convert."
    
    public static let stats: [(value: String, label: String)] = [
        ("10+", "Years Exp."),
        ("100+", "Projects"),
        ("5.0", "Client Rating"),
    ]
    
    public static let skills = ["WordPress", "WooCommerce", "PHP", "JavaScript", "React", "Next.js", "UI/UX", "SEO"]
    
    public struct Link {
        public let title: String
        public let url: String
        public init(title: String, url: String) {
            self.title = title
            self.url = url
        }
    }
    
    public static let links: [Link] = [
        Link(title: "Website", url: "https://fahimm.com/"),
        Link(title: "Contact", url: "https://fahimm.com/contact"),
        Link(title: "LinkedIn", url: "https://www.linkedin.com/in/fahimmurshid/"),
        Link(title: "GitHub", url: "https://github.com/murshed"),
        Link(title: "WordPress.org", url: "https://profiles.wordpress.org/fahimmurshed/"),
        Link(title: "X", url: "https://x.com/wpfahim"),
    ]
    
    /// Developer headshot bundled as a resource (Resources/Developer/fahim-murshed.jpg).
    public static var photoData: Data? {
        // Note: SPM flattens Resources/ subfolders into the bundle root.
        guard let url = Bundle.module.url(forResource: "fahim-murshed", withExtension: "jpg") else {
            return nil
        }
        return try? Data(contentsOf: url)
    }
}
