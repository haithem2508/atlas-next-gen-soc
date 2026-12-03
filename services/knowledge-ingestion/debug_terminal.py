import sys

from pdf_chunking.pdf_embedder import PDFEmbedder
from pathlib import Path



def interactive_search():
    """Interactive search mode"""
    print("\n" + "="*80)
    print("🔐 Cybersecurity Knowledge Base Search")
    print("="*80)
    
    embedder = PDFEmbedder()
    
    info = embedder.get_info()
    if info:
        print(f"\n✅ Connected to collection: '{info['name']}'")
        print(f"   Points: {info['points_count']}")
    
    print(f"\n📊 Model: all-mpnet-base-v2 (768-dimensional vectors)")
    
    print("\n" + "="*80)
    print("Commands:")
    print("  Type your query and press Enter")
    print("  Add ':N' to get top N results (e.g., 'query:10')")
    print("  Type 'help' for examples")
    print("  Type 'quit' to exit")
    print("="*80 + "\n")
    
    while True:
        try:
            user_input = input("🎯 Enter search query: ").strip()
            
            if not user_input:
                print("⚠️ Please enter a query")
                continue
            
            if user_input.lower() in ['quit', 'exit', 'q']:
                print("\n👋 Goodbye!")
                break
            
            if user_input.lower() == 'help':
                print("\n📖 Example queries:")
                print("  - 'incident response banking'")
                print("  - 'ransomware attack mitigation'")
                print("  - 'security breach detection'")
                print("  - 'phishing email identification'")
                continue
            
            top_k = 5
            if ':' in user_input:
                parts = user_input.rsplit(':', 1)
                if parts[1].isdigit():
                    user_input = parts[0].strip()
                    top_k = int(parts[1])
            
            print(f"🔍 Searching for top {top_k} results...")
            results = embedder.search(user_input, top_k=top_k)
            
            print(f"\n{'='*80}")
            print(f"Results for: '{user_input}'")
            print(f"{'='*80}")
            
            if not results:
                print("❌ No results found")
                continue
            
            for i, result in enumerate(results, 1):
                print(f"\n📄 Result {i}:")
                print(f"   Score: {result.score:.4f}")
                print(f"   Type: {result.context_type}")
                if result.source_header:
                    print(f"   Header: {result.source_header}")
                if result.source_subheader:
                    print(f"   Subheader: {result.source_subheader}")
                print(f"   Page: {result.page_num}")
                print(f"   Text:\n{result.text[:400]}...\n")
        
        except KeyboardInterrupt:
            print("\n\n👋 Interrupted. Goodbye!")
            break
        except Exception as e:
            print(f"❌ Error: {e}")
            import traceback
            traceback.print_exc()


if __name__ == "__main__":
    interactive_search()
